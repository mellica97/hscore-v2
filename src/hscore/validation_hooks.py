"""Hooks for the later validation against the reference labels (spec section 11). Nothing here is
sent to a model and nothing here changes the reference sheet.

`reference_source_flags()` marks each reference cell whose label relies on a source that is not
among the CVE's NVD references:

  non-nvd-source  the Reason or Supporting quote cites a URL / domain / gist, or names a source in
                  `validation.named_sources` (e.g. "Black Hat"), that matches no NVD reference URL
                  ("reference relies on non-NVD source")
  needs-check     an ES cell at Demonstrated or above whose reference field names no NVD reference
                  (a named publication, or nothing at all)
  none            every cited source is an NVD reference, or the cell cites no web source

The matching is heuristic: the flags are a starting point for a human check, not a verdict.
"""
from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from .reference_sheet import RefCVE
from .schema import DIMS

_TLDS = ("com|org|net|io|eu|de|cn|edu|gov|me|dev|info|co|uk|fr|jp|ch|nl|us|in|tw|kr|ru|be|at|it|se|no|fi|pl|cz|"
         "ca|au|xyz|tech|ai|app|blog|cc|tv|ly|sh|site|news")
_DOMAIN = re.compile(rf"(?<![\w@./-])((?:[a-z0-9-]+\.)+(?:{_TLDS}))(/[^\s|;,)\]\"'<>]*)?", re.I)
_GIST = re.compile(r"\bgist\s+(?:[\w-]+/)?([0-9a-f]{6,})", re.I)
_ES_REF = re.compile(r"^\s*ES:[^|]*\|.*\|([^|]*?)->\s*(Theoretical|Demonstrated|Weaponized|Active)", re.S)
_LOOKUP = re.compile(r"\bKEV\b|E:[PFHA]\b|CVE record|NVD (record|facts|description)", re.I)


def _host(h: str) -> str:
    h = h.lower()
    return h[4:] if h.startswith("www.") else h


def cited_sources(text: str) -> list[dict]:
    """Web sources a Reason / Supporting quote cites: [{'kind': 'url'|'gist', 'host', 'path', 'text'}]."""
    out, seen = [], set()
    for m in _DOMAIN.finditer(text or ""):
        host, path = _host(m.group(1)), (m.group(2) or "").rstrip(".")
        key = (host, path)
        if key not in seen:
            seen.add(key)
            out.append({"kind": "url", "host": host, "path": path, "text": m.group(0)})
    for m in _GIST.finditer(text or ""):
        if ("gist", m.group(1)) not in seen:
            seen.add(("gist", m.group(1)))
            out.append({"kind": "gist", "host": "gist.github.com", "path": m.group(1), "text": m.group(0)})
    return out


def _matches(src: dict, nvd_urls: list[str]) -> Optional[str]:
    for u in nvd_urls:
        p = urlparse(u)
        host, path = _host(p.netloc), p.path
        if src["kind"] == "gist":
            if src["path"].lower() in u.lower():
                return u
            continue
        if host.endswith(("github.com", "gitlab.com")) and src["host"] == host and src["path"]:
            want = "/".join(src["path"].strip("/").split("/")[:2]).lower()
            if want and path.strip("/").lower().startswith(want):
                return u
            continue
        if host == src["host"] or host.endswith("." + src["host"]) or src["host"].endswith("." + host):
            return u
    return None


def nvd_reference_urls(nvd_record: Optional[dict]) -> list[str]:
    return [r.get("url", "") for r in (nvd_record or {}).get("references", []) if r.get("url")]


def named_sources(text: str, table: dict[str, str]) -> list[dict]:
    """Sources a cell names without a URL (a venue or a researcher's site), mapped to their domain."""
    out = []
    for name, domain in (table or {}).items():
        if re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", text or "", re.I):
            out.append({"kind": "named", "host": _host(domain), "path": "", "text": f"{name} ({domain})"})
    return out


def flag_cell(ref: RefCVE, dim: str, nvd_urls: list[str], named: Optional[dict[str, str]] = None) -> dict:
    lab = ref.labels[dim]
    text = f"{lab.reason}\n{lab.quote}"
    cited = cited_sources(text)
    cited += [n for n in named_sources(text, named or {}) if not any(_matches(n, [f"https://{c['host']}/"]) for c in cited)]
    matched = {s["text"]: _matches(s, nvd_urls) for s in cited}
    unmatched = [t for t, m in matched.items() if not m]
    flag, note = "none", ""
    if unmatched:
        flag, note = "non-nvd-source", "reference relies on non-NVD source"
    elif dim == "ES" and lab.decision in ("D", "W", "A"):
        m = _ES_REF.match(lab.reason)
        field = (m.group(1) if m else "").strip()
        field_sources = cited_sources(field)
        if not _LOOKUP.search(field) and not any(_matches(s, nvd_urls) for s in field_sources):
            flag = "needs-check"
            note = ("the ES reference field names no NVD reference"
                    + (f" ({field[:80]!r})" if field else " (the field is empty)"))
    return {"cve": ref.cve, "set": ref.set, "dim": dim, "letter": lab.decision, "flag": flag, "note": note,
            "cited": "; ".join(s["text"] for s in cited), "unmatched": "; ".join(unmatched),
            "matched_nvd_refs": "; ".join(sorted({m for m in matched.values() if m}))}


def reference_source_flags(refs: list[RefCVE], nvd_records: dict[str, Optional[dict]],
                           named: Optional[dict[str, str]] = None) -> list[dict]:
    """One row per labelled cell (a redacted eval row of the pipeline copy has no labels to check)."""
    return [flag_cell(r, d, nvd_reference_urls(nvd_records.get(r.cve)), named)
            for r in refs if not r.redacted for d in DIMS]


def save_flags(rows: list[dict], path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), quoting=csv.QUOTE_ALL)
        w.writeheader()
        w.writerows(rows)


def load_flags(path: str | Path) -> dict[tuple[str, str], dict]:
    """{(cve, dim): row}: the hook the later validation reads."""
    p = Path(path)
    if not p.exists():
        return {}
    with p.open(newline="", encoding="utf-8") as f:
        return {(r["cve"], r["dim"]): r for r in csv.DictReader(f)}


def load_nvd_records(cache_snapshot: Path, cves: list[str]) -> dict[str, Optional[dict]]:
    out = {}
    for c in cves:
        p = cache_snapshot / "nvd" / f"{c}.json"
        out[c] = json.loads(p.read_text(encoding="utf-8")).get("data") if p.exists() else None
    return out
