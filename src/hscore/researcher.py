"""The Researcher: plain code, no LLM. Builds one Evidence object per CVE.

Sources: NVD API 2.0, the CVE record, CISA KEV, every reference page, GitHub
and Exploit-DB searches, and the CAPEC context from mitre.py.

Cache layout (under cache/):
  blobs/<aa>/<sha256>            raw bytes of every fetched page (content-addressed)
  text/<aa>/<sha256>.txt         text extracted from that blob
  snapshots/<snapshot_id>/
    manifest.json                snapshot id, date, KEV version, Exploit-DB hash
    kev.json  exploitdb.csv
    nvd/<cve>.json  cverecord/<cve>.json  github_search/<cve>.json
    pages/<sha256(url)>.json     fetch metadata for one URL in this snapshot
    evidence/<cve>.json          the Evidence object

Everything is cached, so a re-run reuses the same evidence. A snapshot is written only while it
is being built; a sealed one (see snapshot.py: imported, pinned with its digest, sealed, or made
before sealing existed, such as S20261111) is read-only and used as offline. refresh=True
(--refresh-evidence) re-fetches everything, and only into a snapshot ID that does not exist yet.
Later steps see only the Evidence object, never the live web.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import quote, urlparse

import httpx
from bs4 import BeautifulSoup

from . import cvss as cvsslib
from .config import ROOT, Config, ConfigError
from .evidence import (CpeMatch, CveRecord, CvssEntry, Evidence, Excerpt, Kev, NvdFacts, Page, Pointers,
                       Reference)
from .mitre import load_mitre
from .snapshot import BUILDING, SnapshotSealed, seal_reason

NVD_API ="https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_RECORD_API = "https://cveawg.mitre.org/api/cve/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EXPLOITDB_CSV = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
EXPLOITDB_RAW = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/"
GITHUB_API = "https://api.github.com"

logging.getLogger("pypdf").setLevel(logging.ERROR)  # font-encoding chatter, not errors

_BLOCK_TAGS = ("p", "div", "li", "ul", "ol", "tr", "table", "h1", "h2", "h3", "h4", "h5", "h6", "pre",
               "section", "article", "blockquote", "dt", "dd", "header", "footer", "title", "hr", "form")
_CHALLENGE = re.compile(r"just a moment|enable javascript and cookies|attention required|access denied|"
                        r"verify (that )?you are (a )?human|are you a robot|captcha|request blocked|"
                        r"checking your browser|unusual traffic", re.I)
# Bot-challenge and login / paywall pages. They are never solved or logged into: the page is "blocked".
_BOT_CHALLENGE = re.compile(
    r"I Challenge Thee|proof[- ]of[- ]work|making sure you'?re not a bot|checking (if the site connection is secure|your "
    r"browser)|just a moment\.\.\.|enable javascript and cookies to continue|verify (that )?you are (a )?human|"
    r"are you a robot|captcha|ddos[- ]guard|cf-chl|challenge-platform|anubis|access denied|request blocked", re.I)
_LOGIN_WALL = re.compile(
    r"\b(sign|log) ?in to (continue|view|access|read|see)|please (sign|log) ?in|you must (be )?(sign|log)(ged)? ?in|"
    r"subscribe to (continue|read)|paywall|subscribers only|members only|create (a free |an )?account to (continue|read|view)",
    re.I)


def challenge_or_wall(text: str) -> str:
    """'bot challenge' / 'login or paywall' when a short page is one of those, else ''."""
    head = (text or "")[:4000]
    if _BOT_CHALLENGE.search(head):
        return "bot challenge"
    if len((text or "").strip()) < 3000 and _LOGIN_WALL.search(head):
        return "login or paywall"
    return ""


_SOFT_404 = re.compile(r"page (was |could )?not (be )?found|404 not found|error 404|no longer available|"
                       r"has been removed|does not exist|page you (requested|are looking for)", re.I)
_LOGIN_PATH = re.compile(r"/(login|signin|sign-in|sso|auth|account/logon)\b", re.I)
_SECTION = re.compile(
    r"\b(solutions?|fix(ed|es)?|remediation|mitigations?|workarounds?|time ?line|disclosure|"
    r"proof[- ]of[- ]concept|poc|exploit(ation)?|tested (devices?|versions?|on|products?)|"
    r"affected (products?|versions?|devices?|systems?)|patch(es)?|countermeasures?|recommendations?|"
    r"vendor (response|status|statement)|security updates?|resolution)\b", re.I)
_CODE_EXT = (".py", ".c", ".cpp", ".h", ".sh", ".ino", ".rs", ".go", ".rb", ".js", ".pl", ".tcl", ".s", ".ps1", ".lua")
_GENERIC_TERMS = {"firmware", "software", "device", "devices", "project", "linux", "n/a", "unknown", "system"}


_AGGREGATOR_NAME = re.compile(
    r"cve[-_ ]?(list|lists|database|db|feed|feeds|collection|archive|tracker|monitor|search|poc|pocs|data|json)\b|"
    r"poc[-_ ]?(in[-_ ]github|collection|list|index)|exploit[-_ ]?(db|database|index|archive|collection|watch)|"
    r"advisory[-_ ]?(database|db)|vuln(erability)?[-_ ]?(list|feed|feeds|database|db)|\bnvd\b|"
    r"0day[-. ]?today|awesome[-_ ]|\b(all|every|daily|latest) cves?\b", re.I)


def aggregator_reason(name: str, description: str) -> str:
    """Why a repository is a CVE-list / feed aggregator by its name or description, or '' if it is not."""
    m = _AGGREGATOR_NAME.search(f"{name} {description}")
    return f"name/description matches '{m.group(0)}'" if m else ""


def redirect_to_index(url: str, final_url: str) -> bool:
    """True when a request for a document ended on an index or home page instead: the site's root, an
    ancestor of the requested path, or a single word-like segment ("/research", "/lander"). A document
    that moved to a new address ("/securitybulletin/april-2022-bulletin") is not an index page, and a
    bot-check page that carries the original path in its query is not one either."""
    a, b = urlparse(url), urlparse(final_url or url)
    pa, pb = a.path.rstrip("/"), b.path.rstrip("/")
    if not pa or pa == pb:
        return False
    if pa in (b.query or ""):
        return False
    if not pb:
        return True  # the home page
    if pa.startswith(pb + "/"):
        return True  # an ancestor of the requested path
    segs = [s for s in pb.split("/") if s]
    return len(segs) == 1 and not re.search(r"\d|\.", segs[0])


class OfflineError(RuntimeError):
    """A network request was attempted in offline mode."""


class EvidenceMissing(RuntimeError):
    """Offline mode: the snapshot holds no Evidence for this CVE."""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# --------------------------------------------------------------------------- text
def html_to_text(raw: bytes) -> str:
    markup: bytes | str = raw
    if not raw.startswith((b"\xff\xfe", b"\xfe\xff")):  # no UTF-16 byte-order mark
        try:
            markup = raw.decode("utf-8")  # valid UTF-8 wins over whatever the page's <meta charset> claims
        except UnicodeDecodeError:
            pass
    soup = BeautifulSoup(markup, "lxml")
    for t in soup(["script", "style", "noscript", "svg", "template", "iframe"]):
        t.decompose()
    for br in soup.find_all("br"):
        br.replace_with("\n")
    for t in soup.find_all(_BLOCK_TAGS):
        t.insert_before("\n")
        t.insert_after("\n")
    for t in soup.find_all(["td", "th"]):
        t.insert_after(" ")
    return _tidy(soup.get_text(""))


def pdf_to_text(raw: bytes, max_pages: int = 120) -> str:
    from pypdf import PdfReader
    reader = PdfReader(io.BytesIO(raw))
    return _tidy("\n".join((p.extract_text() or "") for p in reader.pages[:max_pages]))


def _tidy(text: str) -> str:
    lines = [re.sub(r"[ \t ​]+", " ", ln).strip() for ln in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    out, blank = [], False
    for ln in lines:
        if ln:
            out.append(ln)
            blank = False
        elif not blank and out:
            out.append("")
            blank = True
    return "\n".join(out).strip()


def extract_text(raw: bytes, content_type: str) -> tuple[Optional[str], str]:
    """(text, '') or (None, 'binary')."""
    ct = (content_type or "").lower()
    head = raw[:2048].lstrip()
    try:
        if "pdf" in ct or head.startswith(b"%PDF"):
            return pdf_to_text(raw), ""
        if "html" in ct or "xml" in ct or head[:1] == b"<":
            return html_to_text(raw), ""
    except Exception as e:  # a malformed document is unreadable, not a crash
        return None, f"binary ({type(e).__name__})"
    if any(k in ct for k in ("image/", "video/", "audio/", "zip", "gzip", "x-tar", "font", "msword", "officedocument")):
        return None, "binary"
    if b"\x00" in raw[:4096]:
        return None, "binary"
    return _tidy(raw.decode("utf-8", errors="replace")), ""


def units(text: str) -> list[tuple[int, int]]:
    """Lines, with long lines split into sentences. Offsets into `text`."""
    out = []
    for m in re.finditer(r"[^\n]+", text):
        if m.end() - m.start() <= 400:
            out.append((m.start(), m.end()))
            continue
        pos = m.start()
        for s in re.finditer(r"(?<=[.!?])\s+", m.group()):
            out.append((pos, m.start() + s.start()))
            pos = m.start() + s.end()
        if pos < m.end():
            out.append((pos, m.end()))
    return out


def make_excerpts(text: str, cve: str, terms: list[str], cap: int) -> list[tuple[str, int, int]]:
    """Verbatim passages as (kind, start, end). Short pages are kept whole.

    Otherwise: sentences near the CVE ID, then sections on solution / fix /
    mitigation / workaround / timeline / proof of concept / tested devices, then
    sentences near the product name, until `cap` characters are used.
    """
    if len(text) <= cap:
        return [("full-text", 0, len(text))] if text else []
    us = units(text)
    cve_l = cve.lower()
    picks: list[tuple[int, str, int, int]] = []  # (priority, kind, start, end)
    product_hits = 0
    for i, (a, b) in enumerate(us):
        seg = text[a:b]
        low = seg.lower()
        if cve_l in low:
            picks.append((0, "cve-id", us[max(0, i - 1)][0], us[min(len(us) - 1, i + 1)][1]))
        if b - a <= 100 and (m := _SECTION.search(seg)):
            end, j = b, i
            while j + 1 < len(us) and us[j + 1][1] - a <= 1500:
                j += 1
                end = us[j][1]
            picks.append((1, "section:" + m.group(1).lower(), a, end))
        if product_hits < 8 and any(t in low for t in terms):
            product_hits += 1
            picks.append((2, "product", us[max(0, i - 1)][0], us[min(len(us) - 1, i + 1)][1]))
    chosen, used = [], 0
    for _, kind, a, b in sorted(picks, key=lambda p: (p[0], p[2])):
        b = min(b, a + 2000)
        if used + (b - a) > cap:
            continue
        chosen.append((kind, a, b))
        used += b - a
    if not chosen:  # nothing matched: keep the opening of the page
        return [("full-text-truncated", 0, min(cap, len(text)))]
    merged: list[list] = []
    for kind, a, b in sorted(chosen, key=lambda c: c[1]):
        if merged and a <= merged[-1][2] + 1:
            merged[-1][2] = max(merged[-1][2], b)
            if kind not in merged[-1][0].split("+"):
                merged[-1][0] += "+" + kind
        else:
            merged.append([kind, a, b])
    return [(k, a, b) for k, a, b in merged]


# Unreadable live pages that fall back to the web archive, and the fallback rule (recorded on each page; a
# cached page that went through an older rule is tried again, once).
ARCHIVE_REASONS = ("404", "removed", "blocked", "error", "empty", "redirect-to-index")
ARCHIVE_RULE = "closest-200"  # the capture nearest the date; if that is not a page, the nearest one recorded with status 200


def _stamp_time(s: str) -> datetime:
    return datetime.strptime(s[:14].ljust(14, "0"), "%Y%m%d%H%M%S")


def classify(status: Optional[int], final_url: str, url: str, text: Optional[str], note: str) -> tuple[bool, str]:
    """(readable, reason). Reasons: 404, removed, blocked, login, empty, binary, error."""
    if status is None:
        return False, "removed" if note.startswith(("dns", "connect")) else "error"
    if status == 404:
        return False, "404"
    if status == 410:
        return False, "removed"
    if status in (401, 407):
        return False, "login"
    if status in (403, 429, 451) or (status == 503 and text and _CHALLENGE.search(text[:3000])):
        return False, "blocked"
    if status >= 400:
        return False, "error"
    if text is None:
        return False, "binary"
    if _LOGIN_PATH.search(urlparse(final_url).path) and not _LOGIN_PATH.search(urlparse(url).path):
        return False, "login"
    body = text.strip()
    if len(body) < 3000 and _CHALLENGE.search(body):
        return False, "blocked"
    if len(body) < 3000 and _SOFT_404.search(body):
        return False, "removed"
    if len(body) < 200:
        return False, "empty"
    return True, ""


# --------------------------------------------------------------------------- cache
class Cache:
    """Files of one snapshot plus the shared, content-addressed page store. `sealed` (the reason, from
    snapshot.seal_reason) makes every write into the snapshot folder raise SnapshotSealed. Blobs and texts
    are write-once, so a later snapshot can never change what an earlier one points to."""

    def __init__(self, cache_dir: Path, snapshot_id: str, sealed: str = ""):
        self.root, self.snapshot_id, self.sealed = Path(cache_dir), snapshot_id, sealed
        self.snap = self.root / "snapshots" / snapshot_id

    def _check_write(self, what: str) -> None:
        if self.sealed:
            raise SnapshotSealed(f"snapshot {self.snapshot_id} is sealed ({self.sealed}): refusing to write {what}. "
                                 "A sealed snapshot is never changed; new evidence goes into a new snapshot ID "
                                 "(scripts/refresh.py, or scripts/run_researcher.py --snapshot <new ID>).")

    def _blob(self, kind: str, digest: str, suffix: str = "") -> Path:
        return self.root / kind / digest[:2] / (digest + suffix)

    def put_blob(self, raw: bytes) -> str:
        d = sha256(raw)
        p = self._blob("blobs", d)
        if not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(raw)
        return d

    def get_blob(self, digest: str) -> bytes:
        return self._blob("blobs", digest).read_bytes()

    def put_text(self, digest: str, text: str) -> str:
        """Store the text extracted from blob `digest`, once. Returns the stored text: if an earlier fetch of the
        same bytes already stored one, that text is kept (an earlier snapshot points to it) and returned."""
        p = self._blob("text", digest, ".txt")
        if p.exists():
            return p.read_text(encoding="utf-8")
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")  # pages are fetched in parallel
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(p)  # two threads with the same bytes write the same text: either one may land
        return text

    def get_text(self, digest: str) -> str:
        p = self._blob("text", digest, ".txt")
        return p.read_text(encoding="utf-8") if p.exists() else ""

    def path(self, *parts: str) -> Path:
        return self.snap.joinpath(*parts)

    def read_json(self, *parts: str):
        p = self.path(*parts)
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None

    def write_json(self, obj, *parts: str) -> None:
        self._check_write("/".join(parts))
        p = self.path(*parts)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_text(json.dumps(obj, indent=1, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        tmp.replace(p)

    def write_bytes(self, data: bytes, *parts: str) -> None:
        self._check_write("/".join(parts))
        p = self.path(*parts)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_bytes(data)
        tmp.replace(p)

    def delete(self, *parts: str) -> None:
        self._check_write("(delete) " + "/".join(parts))
        self.path(*parts).unlink(missing_ok=True)

    def page_key(self, url: str) -> str:
        return sha256(url.encode()) + ".json"


# --------------------------------------------------------------------------- researcher
class Researcher:
    def __init__(self, cfg: Config, snapshot_id: Optional[str] = None, *, refresh: bool = False, offline: bool = False,
                 cache_dir: Optional[Path] = None, transport: Optional[httpx.BaseTransport] = None,
                 sleep: Callable[[float], None] = time.sleep):
        self.cfg, self.rc, self.refresh, self.offline = cfg, cfg.researcher, refresh, offline
        self.snapshot_id = snapshot_id or cfg.snapshot.pinned
        root = Path(cache_dir or ROOT / "cache")
        if refresh and (root / "snapshots" / self.snapshot_id).exists():
            raise SnapshotSealed(f"--refresh-evidence never writes into an existing snapshot: {self.snapshot_id} already "
                                 f"exists under {root / 'snapshots'}. Re-fetch into a new snapshot ID instead "
                                 "(--snapshot S<date>), or use scripts/refresh.py, which always makes a new one.")
        # A sealed snapshot is read-only: its stored Evidence objects are used exactly as they are (as offline).
        self.sealed = seal_reason(root, self.snapshot_id, (cfg.snapshot.pinned, cfg.snapshot.sha256))
        if self.sealed:
            self.offline = True
        self.cache = Cache(root, self.snapshot_id, self.sealed)
        self._sleep = sleep
        self._http = httpx.Client(follow_redirects=True, timeout=self.rc.timeout_s, transport=transport,
                                  headers={"User-Agent": self.rc.user_agent,
                                           "Accept": "text/html,application/xhtml+xml,application/pdf,*/*;q=0.8",
                                           "Accept-Language": "en-US,en;q=0.9"})
        self._host_lock = threading.Lock()
        self._render_lock = threading.Lock()  # one headless browser at a time
        self._host_next: dict[str, float] = {}
        self._refreshed: set[str] = set()
        self.mitre = load_mitre(cfg)
        self.network_calls = 0
        self._manifest: Optional[dict] = None
        self._kev: Optional[dict] = None
        self._edb: Optional[dict] = None

    # ---- low-level HTTP ---------------------------------------------------
    def _pace(self, url: str, delay: Optional[float] = None) -> None:
        host = urlparse(url).netloc.lower()
        delay = self.rc.per_host_delay_s if delay is None else delay
        with self._host_lock:
            now = time.monotonic()
            wait = max(0.0, self._host_next.get(host, 0.0) - now)
            self._host_next[host] = max(now, self._host_next.get(host, 0.0)) + delay
        if wait > 0:
            self._sleep(wait)

    def _get(self, url: str, *, headers: Optional[dict] = None, params: Optional[dict] = None,
             delay: Optional[float] = None) -> tuple[Optional[int], str, str, bytes, str]:
        """(status, final_url, content_type, body, note). Never raises for network errors."""
        if self.offline:
            raise OfflineError(f"offline mode: refusing to fetch {url}")
        self._pace(url, delay)
        self.network_calls += 1
        if urlparse(url).netloc.lower().endswith("archive.org"):  # the archive wants an identifying client name
            headers = {**(headers or {}), "User-Agent": self.rc.archive_user_agent}
        try:
            with self._http.stream("GET", url, headers=headers, params=params) as r:
                chunks, size = [], 0
                for chunk in r.iter_bytes():
                    chunks.append(chunk)
                    size += len(chunk)
                    if size > self.rc.max_bytes:
                        break
                return r.status_code, str(r.url), r.headers.get("content-type", ""), b"".join(chunks), ""
        except httpx.ConnectError as e:
            kind = "dns" if "name" in str(e).lower() or "resolve" in str(e).lower() else "connect"
            return None, url, "", b"", f"{kind}: {type(e).__name__}"
        except httpx.TimeoutException as e:
            return None, url, "", b"", f"timeout: {type(e).__name__}"
        except (httpx.HTTPError, OSError, ValueError) as e:
            return None, url, "", b"", f"error: {type(e).__name__}"

    def _get_json(self, url: str, *, headers=None, params=None, delay=None, tries: int = 4):
        """JSON from an API, retrying 403/429/5xx. Returns (status, obj|None)."""
        status = None
        for i in range(tries):
            status, _, _, body, _ = self._get(url, headers=headers, params=params, delay=delay)
            if status == 200:
                try:
                    return status, json.loads(body)
                except ValueError:
                    return status, None
            if status in (404, 422):
                return status, None
            self._sleep(min(6.0 * 2 ** i, 60.0))
        return status, None

    def _gh_headers(self) -> dict:
        h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        tok = os.environ.get("GITHUB_TOKEN", "").strip()
        if tok:
            h["Authorization"] = f"Bearer {tok}"
        return h

    # ---- snapshot-level data ------------------------------------------------
    def manifest(self) -> dict:
        if self._manifest is None:
            m = self.cache.read_json("manifest.json")
            if m is None:  # a new snapshot: writable until it is sealed (snapshot.seal)
                now = utc_now()
                m = {"snapshot_id": self.snapshot_id, "created": now, "snapshot_date": now[:10], "status": BUILDING}
                self.cache.write_json(m, "manifest.json")
            self._manifest = m
        return self._manifest

    def _update_manifest(self, **kw) -> None:
        m = self.manifest()
        m.update(kw)
        self.cache.write_json(m, "manifest.json")

    def kev(self) -> dict:
        """The KEV catalogue, downloaded once per snapshot (or again on refresh)."""
        if self._kev is None:
            data = None if (self.refresh and "kev" not in self._refreshed) else self.cache.read_json("kev.json")
            if data is None:
                status, data = self._get_json(KEV_URL)
                if data is None:
                    raise RuntimeError(f"could not download the CISA KEV catalogue (HTTP {status})")
                self.cache.write_json(data, "kev.json")
                self._refreshed.add("kev")
                self._update_manifest(kev={"catalog_version": data.get("catalogVersion", ""),
                                           "date_released": data.get("dateReleased", ""),
                                           "count": data.get("count"), "downloaded": utc_now()})
            self._kev = {"version": data.get("catalogVersion", ""), "date": data.get("dateReleased", ""),
                         "by_cve": {v["cveID"]: v for v in data.get("vulnerabilities", [])}}
        return self._kev

    def exploitdb(self) -> dict:
        """Exploit-DB's own index (files_exploits.csv), as {cve: [entry]}."""
        if self._edb is None:
            p = self.cache.path("exploitdb.csv")
            if not p.exists() or (self.refresh and "edb" not in self._refreshed):
                status, _, _, body, note = self._get(EXPLOITDB_CSV)
                if status != 200 or not body.startswith(b"id,"):
                    raise RuntimeError(f"could not download the Exploit-DB index (HTTP {status} {note})")
                self.cache.write_bytes(body, "exploitdb.csv")
                self._refreshed.add("edb")
                self._update_manifest(exploitdb={"url": EXPLOITDB_CSV, "sha256": sha256(body), "downloaded": utc_now()})
            idx: dict[str, list] = {}
            for row in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8", errors="replace"))):
                for code in (row.get("codes") or "").split(";"):
                    code = code.strip().upper()
                    if code.startswith("CVE-"):
                        idx.setdefault(code, []).append(
                            {"id": row["id"], "file": row["file"], "description": row["description"],
                             "date_published": row["date_published"], "type": row["type"],
                             "platform": row["platform"], "verified": row.get("verified") == "1",
                             "url": f"https://www.exploit-db.com/exploits/{row['id']}"})
            self._edb = idx
        return self._edb

    # ---- per-CVE records ----------------------------------------------------
    def _cached(self, kind: str, cve: str, loader: Callable[[], Optional[dict]]) -> Optional[dict]:
        key = f"{kind}/{cve}"
        if not (self.refresh and key not in self._refreshed):
            hit = self.cache.read_json(kind, f"{cve}.json")
            if hit is not None:
                return hit.get("data")
        data = loader()
        self.cache.write_json({"fetched": utc_now(), "data": data}, kind, f"{cve}.json")
        self._refreshed.add(key)
        return data

    def nvd_record(self, cve: str) -> Optional[dict]:
        """The NVD API 2.0 'cve' object, stored verbatim."""
        def load():
            key = os.environ.get("NVD_API_KEY", "").strip()
            status, obj = self._get_json(NVD_API, params={"cveId": cve},
                                         headers={"apiKey": key} if key else None,
                                         delay=0.7 if key else 6.5)
            if obj is None:
                raise RuntimeError(f"NVD request for {cve} failed (HTTP {status})")
            vulns = obj.get("vulnerabilities") or []
            return vulns[0]["cve"] if vulns else None
        return self._cached("nvd", cve, load)

    def cve_record(self, cve: str) -> Optional[dict]:
        return self._cached("cverecord", cve, lambda: self._get_json(CVE_RECORD_API + cve, delay=0.3)[1])

    def github_search(self, cve: str, nvd_linked: frozenset[str] = frozenset()) -> dict:
        """GitHub pointers for a CVE ID. Up to `github_repos_per_cve` repositories are kept, ranked by stars.

        1. A repository the NVD record links to is always kept.
        2. Otherwise it is kept if the exact CVE ID appears anywhere in its name, description or README,
           the README names at most `github_readme_max_cves` distinct CVE IDs, and it is not a fork, a
           CVE-list / feed aggregator or a copy of a large upstream project.
        3. Every dropped repository is recorded with its reason.
        Requires GITHUB_TOKEN. A kept repository is still only a pointer until the Reference reader has
        classified its contents. `nvd_linked` holds lower-case "owner/repo" names."""
        exact = re.compile(re.escape(cve) + r"(?!\d)", re.I)

        def load():
            if not os.environ.get("GITHUB_TOKEN", "").strip():
                raise ConfigError("GITHUB_TOKEN is required for the GitHub search; add it to .env")
            h = self._gh_headers()
            status, obj = self._get_json(
                f"{GITHUB_API}/search/repositories", headers=h, delay=2.2,
                params={"q": f'"{cve}" in:name,description,readme fork:false', "sort": "stars",
                        "order": "desc", "per_page": "30"})
            counts = {"found": 0, "examined": 0, "kept": 0, "kept_nvd_linked": 0, "skipped_fork": 0,
                      "skipped_no_exact_id": 0, "skipped_too_many_cves": 0, "skipped_aggregator": 0,
                      "skipped_large_project": 0, "skipped_over_limit": 0}
            if obj is None:
                return {"ok": False, "status": status, "counts": counts, "kept": [], "skipped": []}
            counts["found"] = obj.get("total_count", 0)
            ranked = sorted(obj.get("items", []), key=lambda i: (-(i.get("stargazers_count") or 0), i["full_name"].lower()))
            kept, skipped = [], []

            def drop(rec, key, reason):
                counts[key] += 1
                skipped.append({**rec, "reason": reason})

            for i in ranked:
                name, desc = i["full_name"], i.get("description") or ""
                rec = {"full_name": name, "url": i["html_url"], "description": desc,
                       "stars": i.get("stargazers_count") or 0, "created": i.get("created_at", ""),
                       "pushed": i.get("pushed_at", "")}
                linked = name.lower() in nvd_linked
                if len(kept) >= self.rc.github_repos_per_cve and not linked:
                    drop(rec, "skipped_over_limit", f"not examined: {self.rc.github_repos_per_cve} repositories already kept")
                    continue
                counts["examined"] += 1
                if linked:  # rule 1
                    counts["kept_nvd_linked"] += 1
                    kept.append({**rec, "kept_because": "linked from the NVD record"})
                    continue
                if i.get("fork"):
                    drop(rec, "skipped_fork", "fork")
                    continue
                st, _, _, body, _ = self._get(f"{GITHUB_API}/repos/{name}/readme", delay=0.5,
                                              headers={**h, "Accept": "application/vnd.github.raw+json"})
                readme = body.decode("utf-8", "replace") if st == 200 else ""
                where = [w for w, t in (("name", name), ("description", desc), ("README", readme)) if exact.search(t)]
                if not where:
                    drop(rec, "skipped_no_exact_id", "the exact CVE ID is not in the name, description or README")
                    continue
                why = aggregator_reason(name, desc)
                if why:
                    drop(rec, "skipped_aggregator", "aggregator: " + why)
                    continue
                n_cves = len({c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,}", readme, re.I)})
                if n_cves > self.rc.github_readme_max_cves:
                    drop(rec, "skipped_too_many_cves", f"the README names {n_cves} distinct CVE IDs "
                                                       f"(limit {self.rc.github_readme_max_cves})")
                    continue
                # A copy of a large upstream project (a re-upload of a whole library that is not flagged as a
                # fork) is not a proof of concept for this CVE: its README names the ID in release notes.
                branch = i.get("default_branch") or "main"
                _, tree = self._get_json(f"{GITHUB_API}/repos/{name}/git/trees/{quote(branch)}",
                                         headers=h, params={"recursive": "1"}, delay=0.5)
                n_files = sum(1 for t in (tree or {}).get("tree", []) if t.get("type") == "blob")
                if (tree or {}).get("truncated") or n_files > self.rc.github_large_repo_files:
                    drop(rec, "skipped_large_project", f"copy of a large project: {n_files}"
                         + ("+" if (tree or {}).get("truncated") else "") + " files")
                    continue
                kept.append({**rec, "kept_because": "exact CVE ID in " + ", ".join(where), "readme_cve_ids": n_cves})
            counts["kept"] = len(kept)
            return {"ok": True, "status": status, "counts": counts, "kept": kept, "skipped": skipped}
        return self._cached("github_search", cve, load)

    # ---- pages ----------------------------------------------------------------
    def _github_repo_bytes(self, owner: str, repo: str) -> tuple[Optional[int], bytes]:
        """A text rendering of a repository: metadata, file list and README."""
        h = self._gh_headers()
        status, meta = self._get_json(f"{GITHUB_API}/repos/{owner}/{repo}", headers=h, delay=0.5)
        if meta is None:
            return status, b""
        branch = meta.get("default_branch") or "main"
        _, tree = self._get_json(f"{GITHUB_API}/repos/{owner}/{repo}/git/trees/{quote(branch)}",
                                 headers=h, params={"recursive": "1"}, delay=0.5)
        files = sorted((t["path"], t.get("size", 0)) for t in (tree or {}).get("tree", []) if t.get("type") == "blob")
        lines = [f"GitHub repository: {meta.get('full_name', owner + '/' + repo)}",
                 f"Description: {meta.get('description') or '(none)'}",
                 f"Created: {meta.get('created_at', '')}; last push: {meta.get('pushed_at', '')}; "
                 f"stars: {meta.get('stargazers_count', 0)}; fork: {bool(meta.get('fork'))}",
                 "", f"Files ({len(files)}):"]
        lines += [f"- {p} ({s} bytes)" for p, s in files[:300]]
        if len(files) > 300:
            lines.append(f"... and {len(files) - 300} more files")
        st, _, _, body, _ = self._get(f"{GITHUB_API}/repos/{owner}/{repo}/readme", delay=0.5,
                                      headers={**h, "Accept": "application/vnd.github.raw+json"})
        if st == 200 and b"\x00" not in body[:2048]:
            txt = body.decode("utf-8", errors="replace")
            lines += ["", "----- README -----", txt[:20_000] + ("\n[truncated]" if len(txt) > 20_000 else "")]
        else:
            lines += ["", "(no README)"]
        return 200, "\n".join(lines).encode("utf-8")

    def _fetch_live(self, url: str, fetch_url: Optional[str]) -> tuple[Optional[int], str, str, bytes, str]:
        target = fetch_url or url
        u = urlparse(target)
        if u.netloc.lower() in ("github.com", "www.github.com"):
            parts = [p for p in u.path.split("/") if p]
            if len(parts) == 2:
                status, body = self._github_repo_bytes(parts[0], parts[1].removesuffix(".git"))
                return status, target, "text/plain; charset=utf-8", body, "github-api"
            if len(parts) >= 5 and parts[2] == "blob":
                target = f"https://raw.githubusercontent.com/{parts[0]}/{parts[1]}/" + "/".join(parts[3:])
            elif len(parts) == 4 and parts[2] == "commit" and not parts[3].endswith(".patch"):
                target = target.split("#")[0].split("?")[0] + ".patch"
        return self._get(target)

    def _archive_copy(self, url: str, date: Optional[str] = None) -> tuple[str, Optional[str], bytes, str]:
        """(archive_url, text, raw, content_type) of a readable web-archive capture of this same URL closest
        to `date` (YYYY-MM-DD; default: the snapshot date); ("", None, b"", "") if there is none.

        The archive is asked directly for the capture nearest that date; it redirects to the capture
        it has (its 'available' lookup API proved unreliable). That capture can be a recording of the
        site's own block page, 404 or redirect (status 403, 404, 301 ...). Then the archive's index (CDX)
        lists the captures recorded with status 200, and the three closest to the date are tried in turn."""
        stamp = (date or self.manifest()["snapshot_date"]).replace("-", "") + "000000"
        tried: set[str] = set()
        got = self._archive_capture(url, stamp, tried)
        if got:
            return got
        for ts in [t for t in self._archive_ok_stamps(url, stamp) if t not in tried][:3]:
            got = self._archive_capture(url, ts, tried)
            if got:
                return got
        return "", None, b"", ""

    def _archive_capture(self, url: str, stamp: str, tried: set) -> Optional[tuple[str, Optional[str], bytes, str]]:
        """The capture the archive serves for `stamp`, if it is a readable page."""
        status, final, ctype, raw = None, "", "", b""
        for wait in (0, 20, 45):  # the archive rate-limits bursts with 429
            if wait:
                self._sleep(wait)
            status, final, ctype, raw, _ = self._get(f"https://web.archive.org/web/{stamp}id_/{url}", delay=4.0)
            if status not in (429, 500, 502, 503, 504, None):
                break
        m = re.search(r"/web/(\d{14})", final or "")
        if m:
            tried.add(m.group(1))
        if status != 200 or not raw or not m:
            return None
        text, _ = extract_text(raw, ctype)
        archive_url = f"https://web.archive.org/web/{m.group(1)}/{url}"
        if text is None or not classify(200, archive_url, archive_url, text, "")[0]:
            return None
        return archive_url, text, raw, ctype

    def _archive_ok_stamps(self, url: str, stamp: str) -> list[str]:
        """Timestamps of the archive's captures of this URL recorded with status 200, closest to `stamp` first."""
        status, body = None, b""
        for wait in (0, 20, 45):
            if wait:
                self._sleep(wait)
            status, _, _, body, _ = self._get("https://web.archive.org/cdx/search/cdx", delay=4.0, params={
                "url": url, "output": "json", "fl": "timestamp", "filter": "statuscode:200", "collapse": "digest",
                "limit": "2000"})
            if status not in (429, 500, 502, 503, 504, None):
                break
        if status != 200:
            return []
        try:
            rows = json.loads(body or b"[]")
        except ValueError:
            return []
        stamps = sorted({r[0] for r in rows[1:] if isinstance(r, list) and r and re.fullmatch(r"\d{14}", str(r[0]))})
        t = _stamp_time(stamp)
        return sorted(stamps, key=lambda s: (abs((_stamp_time(s) - t).total_seconds()), s))

    def _render(self, url: str) -> dict:
        """Load a page once in headless Chromium: no login, no interaction, no challenge solving."""
        if self.offline:
            raise OfflineError(f"offline mode: refusing to render {url}")
        t0 = time.monotonic()
        out = {"ok": False, "status": None, "final_url": url, "html": b"", "note": "", "seconds": 0.0}
        budget_ms = int(self.rc.render_timeout_s * 1000)
        with self._render_lock:
            self.network_calls += 1
            try:
                from playwright.sync_api import TimeoutError as PWTimeout
                from playwright.sync_api import sync_playwright
                with sync_playwright() as p:
                    browser = p.chromium.launch(headless=True)
                    try:
                        ctx = browser.new_context(user_agent=self.rc.user_agent, accept_downloads=False,
                                                  java_script_enabled=True)
                        page = ctx.new_page()
                        resp = page.goto(url, timeout=budget_ms, wait_until="domcontentloaded")
                        left = budget_ms - int((time.monotonic() - t0) * 1000)
                        if left > 500:
                            try:
                                page.wait_for_load_state("networkidle", timeout=min(left, 15_000))
                            except PWTimeout:
                                pass  # keep what has loaded so far
                        out.update(ok=True, status=resp.status if resp else None, final_url=page.url,
                                   html=page.content().encode("utf-8"))
                    finally:
                        browser.close()
            except Exception as e:  # a timeout or a browser error: the page stays unreadable
                out["note"] = f"render failed: {type(e).__name__}: {str(e).splitlines()[0][:140]}"
        out["seconds"] = round(time.monotonic() - t0, 2)
        return out

    def page(self, url: str, fetch_url: Optional[str] = None, published: Optional[str] = None) -> Page:
        """Fetch (or load from cache) one reference page.

        A page that redirects to an index or home page is unreadable (`redirect-to-index`); the web-archive
        capture of the same URL closest to the CVE's publication date (`published`) is read instead."""
        key = self.cache.page_key(url)
        if not (self.refresh and url not in self._refreshed):
            hit = self.cache.read_json("pages", key)
            if hit is not None:
                cached = Page.model_validate(hit)
                stale_redirect = cached.readable and not cached.via_archive and redirect_to_index(cached.url, cached.final_url)
                stale_empty = (self.rc.render_empty and not cached.readable and cached.unreadable_reason == "empty"
                               and not cached.render_attempted)
                stale_archive = (self.rc.use_web_archive and not cached.readable
                                 and cached.unreadable_reason in ARCHIVE_REASONS and cached.archive_rule != ARCHIVE_RULE)
                if not (stale_redirect or stale_empty or stale_archive):
                    return cached  # (a page cached before a newer rule applied is fetched again, once)
        status, final_url, ctype, raw, note = self._fetch_live(url, fetch_url)
        text, why = (None, "") if status is None or not raw else extract_text(raw, ctype)
        if text is not None:
            text = text[: self.rc.max_text_chars]
        readable, reason = classify(status, final_url, url, text, note)
        if readable and redirect_to_index(url, final_url):
            readable, reason, note = False, "redirect-to-index", f"redirected to {final_url}"
        wall = "" if readable else challenge_or_wall(raw[:20000].decode("utf-8", "replace") + "\n" + (text or ""))
        if wall and reason in ("empty", "error", "removed"):
            reason, note = "blocked", f"{wall} page (not solved)"
        page = Page(url=url, fetched=utc_now(), http_status=status, final_url=final_url,
                    content_type=ctype.split(";")[0].strip(), readable=readable, unreadable_reason=reason,
                    detail=note or why)
        if not readable and reason == "empty" and self.rc.render_empty and status == 200:
            r = self._render(fetch_url or url)
            page.render_attempted, page.render_s = True, r["seconds"]
            if not r["ok"]:
                page.render_note = r["note"]
            else:
                rtext = html_to_text(r["html"])[: self.rc.max_text_chars]
                rwall = challenge_or_wall(rtext)
                ok, rreason = classify(r["status"] or 200, r["final_url"], url, rtext, "")
                if rwall:
                    page.unreadable_reason, page.render_note = "blocked", f"rendered page is a {rwall} (not solved)"
                elif ok and redirect_to_index(url, r["final_url"]):
                    page.unreadable_reason = "redirect-to-index"
                    page.render_note = f"rendered page redirected to {r['final_url']}"
                elif ok:
                    page.readable, page.rendered, page.unreadable_reason = True, True, ""
                    page.http_status, page.final_url = r["status"] or page.http_status, r["final_url"]
                    page.render_note = f"text from a headless Chromium render ({r['seconds']} s)"
                    raw, text = r["html"], rtext
                else:
                    page.unreadable_reason = "blocked" if rreason == "login" else rreason
                    page.render_note = f"rendered page still unreadable ({rreason})"
            readable, reason = page.readable, page.unreadable_reason
        if not readable and self.rc.use_web_archive and reason in ARCHIVE_REASONS:
            page.archive_rule = ARCHIVE_RULE
            archive_url, atext, araw, _ = self._archive_copy(
                url, published if reason == "redirect-to-index" and published else None)
            if atext is not None:
                atext = atext[: self.rc.max_text_chars]
                ok, _ = classify(200, archive_url, archive_url, atext, "")
                if ok:
                    page.readable, page.via_archive, page.archive_url = True, True, archive_url
                    page.archive_timestamp = (re.search(r"/web/(\d{14})/", archive_url) or [None, ""])[1]
                    page.detail = (f"live page unreadable ({reason}"
                                   + (f", {note}" if reason == "redirect-to-index" else "")
                                   + "); text is from the web-archive copy of the same URL"
                                   + (f" closest to the publication date {published}"
                                      if reason == "redirect-to-index" and published else ""))
                    page.unreadable_reason = ""
                    raw, text = araw, atext
        if raw:
            page.sha256 = self.cache.put_blob(raw)
        if page.readable and text:
            text = self.cache.put_text(page.sha256, text)  # the text already stored for these bytes, if any
            page.text_sha256, page.text_chars = sha256(text.encode("utf-8")), len(text)
        self.cache.write_json(page.model_dump(mode="json"), "pages", key)
        self._refreshed.add(url)
        return page

    # ---- parsing ----------------------------------------------------------------
    @staticmethod
    def _cvss_entries(nvd: dict, rec: Optional[dict]) -> list[CvssEntry]:
        out: list[CvssEntry] = []
        cna_id = nvd.get("sourceIdentifier", "")
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            for m in (nvd.get("metrics") or {}).get(key, []):
                d, src = m.get("cvssData", {}), m.get("source", "")
                out.append(CvssEntry(
                    version=str(d.get("version", "")), vector=d.get("vectorString", ""),
                    base_score=d.get("baseScore"), base_severity=d.get("baseSeverity"), source=src,
                    source_kind="nvd" if src == "nvd@nist.gov" else ("cna" if src == cna_id else "other"),
                    record="nvd", exploit_maturity=cvsslib.exploit_maturity(d.get("vectorString")),
                    remediation_level=cvsslib.remediation_level(d.get("vectorString"))))
        containers = (rec or {}).get("containers") or {}
        groups = [("cna", containers.get("cna") or {})] + [("other", a) for a in containers.get("adp", [])]
        assigner = ((rec or {}).get("cveMetadata") or {}).get("assignerShortName", "")
        for kind, cont in groups:
            src = assigner if kind == "cna" else (cont.get("providerMetadata") or {}).get("shortName", "adp")
            for m in cont.get("metrics", []):
                for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                    d = m.get(k)
                    if d and d.get("vectorString"):
                        out.append(CvssEntry(
                            version=str(d.get("version", k[5:].replace("_", "."))), vector=d["vectorString"],
                            base_score=d.get("baseScore"), base_severity=d.get("baseSeverity"),
                            source=src, source_kind=kind, record="cve-record",
                            exploit_maturity=cvsslib.exploit_maturity(d["vectorString"]),
                            remediation_level=cvsslib.remediation_level(d["vectorString"])))
        return out

    def _nvd_facts(self, nvd: dict, rec: Optional[dict]) -> NvdFacts:
        desc = next((d["value"] for d in nvd.get("descriptions", []) if d.get("lang") == "en"), "")
        entries = self._cvss_entries(nvd, rec)
        order = {("nvd", "3.1"): 0, ("nvd", "3.0"): 1, ("cna", "3.1"): 2, ("cna", "3.0"): 3,
                 ("other", "3.1"): 4, ("other", "3.0"): 5}
        v3 = sorted((e for e in entries if e.version in ("3.1", "3.0") and e.base_score is not None),
                    key=lambda e: (order[(e.source_kind, e.version)], e.record != "nvd"))
        v4 = sorted((e for e in entries if e.version == "4.0"), key=lambda e: (e.source_kind != "cna", e.record != "nvd"))
        cwes: dict[str, list] = {}
        for w in nvd.get("weaknesses", []):
            for d in w.get("description", []):
                cwes.setdefault(d.get("value", ""), []).append(w.get("source", ""))
        cpe, vendors, products = [], [], []
        for conf in nvd.get("configurations", []):
            for node in conf.get("nodes", []):
                for c in node.get("cpeMatch", []):
                    cpe.append(CpeMatch(criteria=c.get("criteria", ""), vulnerable=bool(c.get("vulnerable", True)),
                                        version_start_including=c.get("versionStartIncluding"),
                                        version_start_excluding=c.get("versionStartExcluding"),
                                        version_end_including=c.get("versionEndIncluding"),
                                        version_end_excluding=c.get("versionEndExcluding")))
                    parts = c.get("criteria", "").split(":")
                    if c.get("vulnerable", True) and len(parts) > 4:
                        vendors.append(parts[3])
                        products.append(f"{parts[3]}:{parts[4]}")
        return NvdFacts(
            description=desc, vuln_status=nvd.get("vulnStatus", ""), published=nvd.get("published", ""),
            last_modified=nvd.get("lastModified", ""), source_identifier=nvd.get("sourceIdentifier", ""),
            cvss=entries,
            cvss_v3=({"version": v3[0].version, "base_score": v3[0].base_score, "vector": v3[0].vector,
                      "band": cvsslib.band(v3[0].base_score), "source": v3[0].source} if v3 else {}),
            cvss_v4=({"vector": v4[0].vector, "base_score": v4[0].base_score, "source": v4[0].source} if v4 else {}),
            cwes=[{"id": k, "sources": sorted(set(v))} for k, v in cwes.items() if k],
            cpe=cpe, vendors=sorted(set(vendors)), products=sorted(set(products)))

    @staticmethod
    def _cve_record_facts(rec: Optional[dict]) -> CveRecord:
        if not rec or "containers" not in rec:
            return CveRecord()
        cna = rec["containers"].get("cna") or {}
        affected = [{"vendor": a.get("vendor", ""), "product": a.get("product", ""),
                     "versions": [{k: v.get(k) for k in ("version", "lessThan", "lessThanOrEqual", "status") if v.get(k)}
                                  for v in a.get("versions", [])][:20]}
                    for a in cna.get("affected", [])]
        ssvc = None
        for adp in rec["containers"].get("adp", []):
            for m in adp.get("metrics", []):
                other = m.get("other") or {}
                if other.get("type") == "ssvc":
                    for opt in (other.get("content") or {}).get("options", []):
                        ssvc = opt.get("Exploitation", ssvc)
        return CveRecord(available=True, assigner=(rec.get("cveMetadata") or {}).get("assignerShortName", ""),
                         affected=affected, ssvc_exploitation=ssvc)

    @staticmethod
    def _terms(facts: NvdFacts, rec: CveRecord) -> list[str]:
        raw = list(facts.vendors) + [p.split(":", 1)[1] for p in facts.products]
        for a in rec.affected:
            raw += [a.get("vendor", ""), a.get("product", "")]
        terms = set()
        for t in raw:
            t = re.sub(r"\\(.)", r"\1", t).replace("_", " ").lower().strip()
            t = re.sub(r"\s+firmware$", "", t)
            if len(t) >= 4 and t not in _GENERIC_TERMS:
                terms.add(t)
        return sorted(terms)

    # ---- the Evidence object ----------------------------------------------------
    def load_evidence(self, cve: str) -> Optional[Evidence]:
        hit = self.cache.read_json("evidence", f"{cve}.json")
        return Evidence.model_validate(hit) if hit is not None else None

    def research(self, cve: str) -> Evidence:
        """Build the Evidence for one CVE from cache, fetching only what is missing. Offline, the stored
        Evidence object of the snapshot is returned as it is, and a missing one is an error."""
        if self.offline:
            ev = self.load_evidence(cve)
            if ev is None:
                raise EvidenceMissing(f"offline mode: snapshot {self.snapshot_id} has no evidence for {cve}")
            return ev
        man = self.manifest()
        ev = Evidence(cve=cve, snapshot_id=self.snapshot_id, snapshot_date=man["snapshot_date"])
        nvd = self.nvd_record(cve)
        if nvd is None:
            ev.problems.append("not found in NVD")
            return self._finish(ev)
        if nvd.get("vulnStatus") == "Rejected":  # stop here: nothing is scored for a rejected CVE
            ev.rejected = True
            ev.nvd = NvdFacts(vuln_status="Rejected", last_modified=nvd.get("lastModified", ""),
                              published=nvd.get("published", ""),
                              description=next((d["value"] for d in nvd.get("descriptions", [])
                                                if d.get("lang") == "en"), ""))
            return self._finish(ev)

        rec = self.cve_record(cve)
        ev.nvd = self._nvd_facts(nvd, rec)
        ev.cve_record = self._cve_record_facts(rec)
        kev = self.kev()
        hit = kev["by_cve"].get(cve)
        ev.kev = Kev(listed=hit is not None, date_added=(hit or {}).get("dateAdded"),
                     catalog_version=kev["version"], catalog_date=kev["date"])
        ev.capec_context = self.mitre.capec_context([c["id"] for c in ev.nvd.cwes])

        # references: NVD's, then any extra ones in the CVE record, then search hits whose contents are fetched
        todo: list[tuple[str, str, list[str], Optional[str]]] = []  # (url, origin, tags, fetch_url)
        seen: set[str] = set()

        def add(url, origin, tags=(), fetch_url=None):
            url = (url or "").strip()
            if url and url not in seen:
                seen.add(url)
                todo.append((url, origin, list(tags), fetch_url))

        for r in nvd.get("references", []):
            add(r.get("url"), "nvd", r.get("tags") or [])
        for r in (((rec or {}).get("containers") or {}).get("cna") or {}).get("references", []):
            add(r.get("url"), "cve-record")
        edb = self.exploitdb().get(cve, [])
        for e in edb:
            add(e["url"], "exploit-db", fetch_url=EXPLOITDB_RAW + e["file"])
        linked = frozenset(
            "/".join(urlparse(u).path.strip("/").split("/")[:2]).removesuffix(".git").lower()
            for u, o, _, _ in todo if o == "nvd" and urlparse(u).netloc.lower() in ("github.com", "www.github.com")
            and len(urlparse(u).path.strip("/").split("/")) >= 2)
        gh = self.github_search(cve, linked)
        for i in gh["kept"]:
            add(i["url"], "github-search")
        ev.pointers = Pointers(
            github=gh["kept"], github_counts=gh["counts"], github_skipped=gh["skipped"], exploitdb=edb,
            nvd_exploit_tagged=[u for u, o, tags, _ in todo if o == "nvd" and "Exploit" in tags],
            notes=([] if gh.get("ok") else ["GitHub search failed; no GitHub pointers recorded"]))

        with ThreadPoolExecutor(max_workers=self.rc.fetch_workers) as pool:
            published = (nvd.get("published") or "")[:10] or None
            pages = list(pool.map(lambda t: self.page(t[0], t[3], published), todo))

        terms = self._terms(ev.nvd, ev.cve_record)
        for n, ((url, origin, tags, _), page) in enumerate(zip(todo, pages), start=1):
            ref = Reference(id=f"R{n}", url=url, origin=origin, nvd_tags=tags, page=page)
            if page.readable:
                text = self.cache.get_text(page.sha256)
                for k, (kind, a, b) in enumerate(make_excerpts(text, cve, terms, self.rc.excerpt_chars_per_reference), 1):
                    ref.excerpts.append(Excerpt(id=f"R{n}.{k}", kind=kind, start=a, end=b, text=text[a:b]))
            ev.references.append(ref)

        if not ev.nvd.description.strip():
            ev.problems.append("no description")
        if not any(r.page.readable for r in ev.references):
            ev.problems.append("no readable reference")
        return self._finish(ev)

    def _finish(self, ev: Evidence) -> Evidence:
        ev.evidence_sha256 = ev.compute_hash()
        self.cache.write_json(ev.model_dump(mode="json"), "evidence", f"{ev.cve}.json")
        return ev
