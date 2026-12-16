"""Dynamic refresh (build spec section 9): re-check the sources that change after scoring, and re-score only
what they affect, into a NEW evidence snapshot.

PAD, HL and AS describe the vulnerability itself and are never re-scored. ES and MS change as exploits appear
and fixes ship. One refresh, for the models in config.yaml `refresh.models` (default: the primary model):

1. KEV. The catalogue is downloaded again. A corpus CVE whose stored Evidence is not KEV-listed but which the
   catalogue now lists moves to ES Active through the KEV lookup rule (rules.apply_es_lookups), with the reason
   "KEV listed <date>": code, no model call.
2. NVD. Records modified since the last refresh (lastModStartDate/lastModEndDate, windows of at most
   `nvd_max_window_days` = NVD's 120-day maximum, paged 2,000 at a time, paced for NVD's rate limit). For each
   changed corpus CVE: the Researcher again (into the new snapshot, from the changed record), then the Reference
   reader, the ES scorer and the MS scorer with the stored HL root_unpatchable, then checks C1-C10 (the spec's
   C1-C8 plus C9-C10) and the score. A newly rejected CVE becomes `rejected`.
3. GitHub (every `github_every_days` days, or --github yes): for CVEs whose ES is below Weaponized, repositories
   the pipeline's own keep rule (Researcher.github_search) now keeps that the previous snapshot's search did not.
   The Reference reader classifies each new repository first; ES is re-scored only if one is exploit evidence
   (3a, 3b, 6a, 6b, or a reported result, with a verified quote). Otherwise ES stays and the row is recorded.

Carried cells (PAD, HL, AS, and any cell not re-scored) are copied unchanged except that their passage IDs are
renumbered when the new evidence numbers the same passage differently; a passage that is gone is reported, and
C8/C9 then judge the cell as they would any other. Reviewer overrides are never overwritten: an overridden cell is
never re-scored, and when the trigger brought new evidence for it, it goes back to the review queue with reason
`evidence-changed` (KEV and GitHub concern ES; an NVD change concerns every overridden cell of that CVE).
Every change goes to <state>/refresh_log.jsonl (time, CVE, model, dimension, old and new letter, reason, evidence
hashes). The new snapshot holds the new evidence of the triggered CVEs and everything else copied unchanged from
its parent; it is sealed at the end, and the parent (for example the pinned S20261111) is never written.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, Optional
from urllib.parse import urlparse

from . import review, rules, snapshot
from .config import ROOT, Config, ConfigError
from .cost import LIST_PRICES, list_cost, summarise_calls
from .evidence import Evidence, Excerpt, Kev, Reference
from .prompts import passage_map, quotable
from .reference_reader import classify_reference
from .researcher import GITHUB_API, KEV_URL, NVD_API, Researcher, make_excerpts, utc_now
from .runner import CELLS, Context, _pointers, _record_shell, score_cve
from .schema import DIMS, ESCell, Record
from .scorers import reader_messages, scorer_messages
from .store import Store

STATE_FILE, LOG_FILE = "refresh_state.json", "refresh_log.jsonl"
REFRESHED_DIMS = ("ES", "MS")
EXPLOIT_CATEGORIES = (rules.CAT_3A, rules.CAT_3B, rules.CAT_6A, rules.CAT_6B)
PID_FIELDS = ("passage_id", "location_passage_id", "deployed_fix_passage_id")
NVD_FIELDS = ("vulnStatus", "descriptions", "metrics", "weaknesses", "configurations", "references", "cveTags",
              "evaluatorComment", "vendorComments", "cisaExploitAdd")
CHECKS_RUN = "C1-C10"


class RefreshError(Exception):
    pass


class CostLimit(RefreshError):
    """The model calls would cost more than refresh.max_cost_usd: nothing more is re-scored."""


class RefreshFailed(RefreshError):
    """A model call failed for one record; the stored record is kept and the CVE is retried next time."""


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(s: str) -> datetime:
    return datetime.fromisoformat(s.rstrip("Z")[:19]).replace(tzinfo=timezone.utc)


def _nvd_iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def _pid(x: Optional[str]) -> str:
    return (x or "").strip().strip("[]")


@dataclass
class Trigger:
    cve: str
    kind: str  # kev | nvd | github | retry
    detail: dict = field(default_factory=dict)
    simulated: bool = False

    def summary(self) -> dict:
        return {"kind": self.kind, "simulated": self.simulated,
                **{k: v for k, v in self.detail.items() if k not in ("record", "search")}}


# --------------------------------------------------------------------------- state and models
def load_state(state_dir: Path, cfg: Config, models: Optional[list[str]] = None) -> dict:
    p = Path(state_dir) / STATE_FILE
    st = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    if "snapshot" not in st:  # first refresh: the snapshot the stored records were scored on (most of them)
        ids: dict[str, int] = {}
        for m in models or []:
            for f in (Path(state_dir) / "results" / m).glob("CVE-*.json"):
                sid = json.loads(f.read_text(encoding="utf-8")).get("snapshot_id") or ""
                if sid:
                    ids[sid] = ids.get(sid, 0) + 1
        st["snapshot"] = max(ids, key=ids.get) if ids else cfg.snapshot.pinned
    st.setdefault("nvd_checked_until", None)
    st.setdefault("github_checked", None)
    st.setdefault("pending", {})  # cve -> trigger kinds left for the next refresh (a failed or cost-stopped record)
    st.setdefault("refreshes", [])
    return st


def save_state(state_dir: Path, st: dict) -> None:
    p = Path(state_dir) / STATE_FILE
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(st, indent=1, ensure_ascii=False), encoding="utf-8")
    tmp.replace(p)


def refresh_models(cfg: Config, requested: Optional[list[str]] = None) -> list[str]:
    allowed = list(cfg.refresh.models) or [cfg.primary_model]
    if not requested:
        return allowed
    bad = [m for m in requested if m not in allowed]
    if bad:
        raise ConfigError(f"a refresh re-scores only the models listed under refresh.models in config.yaml "
                          f"({', '.join(allowed)}), not {', '.join(bad)}")
    return list(requested)


# --------------------------------------------------------------------------- triggers
def kev_triggers(current: dict, listed_before: dict[str, bool], corpus: set[str], simulated: set[str]) -> list[Trigger]:
    """Corpus CVEs the catalogue lists now whose stored Evidence is not KEV-listed."""
    out = []
    for v in current.get("vulnerabilities", []):
        c = v.get("cveID")
        if c in corpus and not listed_before.get(c, False):
            out.append(Trigger(c, "kev", {"date_added": v.get("dateAdded"), "catalog_version": current.get("catalogVersion")},
                               c in simulated))
    return out


def nvd_modified(http: Researcher, start: datetime, end: datetime, max_days: int, api_key: str,
                 log: Callable[[str], None] = print) -> tuple[dict, dict]:
    """Every NVD record modified in [start, end]: windows of at most max_days, 2,000 per page, paced."""
    windows, s = [], start
    while s < end:
        e = min(s + timedelta(days=max_days), end)
        windows.append((s, e))
        s = e
    seen, pages = {}, 0
    for s, e in windows:
        idx = 0
        while True:
            params = {"lastModStartDate": _nvd_iso(s), "lastModEndDate": _nvd_iso(e), "resultsPerPage": "2000",
                      "startIndex": str(idx)}
            status, obj = http._get_json(NVD_API, params=params, headers={"apiKey": api_key} if api_key else None,
                                         delay=0.7 if api_key else 6.5)  # NVD: 50 (with a key) or 5 requests per 30 s
            if obj is None:
                raise RefreshError(f"NVD lastMod query failed (HTTP {status}) for {_nvd_iso(s)} .. {_nvd_iso(e)}, "
                                   f"startIndex {idx}")
            pages += 1
            total = obj.get("totalResults", 0)
            for v in obj.get("vulnerabilities", []):
                seen[v["cve"]["id"]] = v["cve"]
            idx += obj.get("resultsPerPage") or 2000
            log(f"  NVD {_nvd_iso(s)} .. {_nvd_iso(e)}: page {pages}, {min(idx, total):,} of {total:,}")
            if idx >= total or not obj.get("vulnerabilities"):
                break
    return seen, {"start": _nvd_iso(start), "end": _nvd_iso(end), "windows": len(windows), "pages": pages,
                  "records_modified": len(seen), "api_key_used": bool(api_key)}


def _read_data(p: Path) -> dict:
    return (json.loads(p.read_text(encoding="utf-8")).get("data") or {}) if p.exists() else {}


def nvd_triggers(parent: Path, modified: dict, corpus: list[str], simulated: set[str]) -> list[Trigger]:
    """Corpus CVEs whose NVD record differs (lastModified) from the parent snapshot's copy."""
    out = []
    for c in corpus:
        cur = modified.get(c)
        if cur is None:
            continue
        old = _read_data(parent / "nvd" / f"{c}.json")
        if cur.get("lastModified") == old.get("lastModified") and c not in simulated:
            continue
        old_refs = {r.get("url") for r in old.get("references", [])}
        out.append(Trigger(c, "nvd", {
            "stored_last_modified": old.get("lastModified"), "current_last_modified": cur.get("lastModified"),
            "fields_changed": [f for f in NVD_FIELDS if json.dumps(cur.get(f), sort_keys=True) != json.dumps(old.get(f), sort_keys=True)],
            "references_added": [r.get("url") for r in cur.get("references", []) if r.get("url") not in old_refs],
            "newly_rejected": cur.get("vulnStatus") == "Rejected" and old.get("vulnStatus") != "Rejected",
            "record": cur}, c in simulated))
    return out


def linked_repos(nvd: Optional[dict]) -> frozenset[str]:
    """owner/repo names the NVD record links to (as Researcher.research derives them)."""
    out = set()
    for r in (nvd or {}).get("references", []):
        u = urlparse(r.get("url", ""))
        parts = u.path.strip("/").split("/")
        if u.netloc.lower() in ("github.com", "www.github.com") and len(parts) >= 2:
            out.add("/".join(parts[:2]).removesuffix(".git").lower())
    return frozenset(out)


def github_triggers(cfg: Config, parent: Path, cves: list[str], scratch: Path, transport=None,
                    sleep: Callable[[float], None] = time.sleep,
                    log: Callable[[str], None] = print) -> tuple[list[Trigger], dict]:
    """New repositories the keep rule keeps now, against the parent snapshot's search, for `cves`. The keep rule
    runs in a throwaway snapshot under `scratch`; nothing is written anywhere else."""
    res = Researcher(cfg, "GITHUB-CHECK", cache_dir=scratch, transport=transport, sleep=sleep)
    h = res._gh_headers()
    if "Authorization" not in h:
        raise ConfigError("GITHUB_TOKEN is required for the GitHub re-check; add it to .env")
    out, failures, unseen_n, t0 = [], [], 0, time.monotonic()
    for n, c in enumerate(cves, 1):
        old = _read_data(parent / "github_search" / f"{c}.json")
        known = {i["full_name"].lower() for i in old.get("kept", []) + old.get("skipped", [])}
        status, obj = res._get_json(f"{GITHUB_API}/search/repositories", headers=h, delay=2.2,
                                    params={"q": f'"{c}" in:name,description,readme fork:false', "sort": "stars",
                                            "order": "desc", "per_page": "30"})
        if obj is None:
            failures.append(c)
        elif any(i["full_name"].lower() not in known for i in obj.get("items", [])):
            unseen_n += 1
            gh = res.github_search(c, linked_repos(_read_data(parent / "nvd" / f"{c}.json")))
            old_kept = {i["full_name"].lower() for i in old.get("kept", [])}
            new = [i for i in gh["kept"] if i["full_name"].lower() not in old_kept]
            if new:
                out.append(Trigger(c, "github", {"new_repos": [{k: i.get(k) for k in ("full_name", "url", "created", "pushed",
                                                                                       "stars", "kept_because")} for i in new],
                                                 "search": gh}))
        if n % 50 == 0 or n == len(cves):
            log(f"  GitHub {n}/{len(cves)} ({time.monotonic() - t0:.0f} s): new repositories kept for {len(out)} CVE(s)")
    return out, {"cves_checked": len(cves), "search_failures": failures, "cves_with_unseen_repos": unseen_n,
                 "cves_with_newly_kept_repos": len(out)}


# --------------------------------------------------------------------------- plan
def plan(triggers: dict[str, list[Trigger]], models: list[str], store: Store, overrides: list[dict]) -> list[dict]:
    """What a refresh does per (CVE, model). Nothing is written."""
    acts = []
    for cve in sorted(triggers):
        ts = triggers[cve]
        kinds = {t.kind for t in ts}
        nvd = next((t for t in ts if t.kind == "nvd"), None)
        for m in models:
            rec = store.load(m, cve)
            a = {"cve": cve, "model": m, "triggers": [t.summary() for t in ts], "simulated": any(t.simulated for t in ts),
                 "rescore": [], "kev_move": None, "classify": [], "requeue": [], "rejected": False, "overridden": [],
                 "skip": "", "notes": []}
            if rec is None:
                a["skip"] = "no stored result for this model"
            elif rec.status in ("failed", "rejected"):
                a["skip"] = (f"the stored result is {rec.status}; a refresh re-scores only ES and MS of a scored record "
                             "(score this CVE with run_corpus.py)")
            else:
                ov = sorted(review.overrides_for(rec, overrides))
                a["overridden"] = ov
                if nvd is not None or "retry" in kinds:
                    if nvd is not None and nvd.detail.get("newly_rejected"):
                        a["rejected"] = True
                    else:
                        a["rescore"] = [d for d in REFRESHED_DIMS if d not in ov]
                        a["requeue"] = ov  # an NVD change is new evidence for every overridden cell of this CVE
                else:
                    if "kev" in kinds:
                        if "ES" in ov:
                            a["requeue"].append("ES")
                        elif rec.ES.letter != "A":
                            a["kev_move"] = next(t for t in ts if t.kind == "kev").detail.get("date_added")
                        else:
                            a["notes"].append("ES is already Active")
                    if "github" in kinds:
                        if rec.ES.letter not in ("T", "D"):
                            a["notes"].append(f"ES is {rec.ES.letter or 'empty'}: the GitHub re-check is for CVEs below Weaponized")
                        elif "ES" in ov:
                            a["requeue"] = sorted(set(a["requeue"]) | {"ES"})
                        else:
                            a["classify"] = [r["full_name"] for t in ts if t.kind == "github" for r in t.detail["new_repos"]]
            if not a["skip"] and not (a["rescore"] or a["kev_move"] or a["classify"] or a["requeue"] or a["rejected"]):
                a["skip"] = "; ".join(a["notes"]) or "nothing to change"
            acts.append(a)
    return acts


def describe(a: dict) -> str:
    """One line: what would be re-scored for this action."""
    if a["skip"]:
        return f"nothing ({a['skip']})"
    parts = []
    if a["rejected"]:
        parts.append("record becomes rejected (NVD now rejects the CVE)")
    if a["rescore"]:
        parts.append(f"{' and '.join(a['rescore'])} re-scored (Researcher again, Reference reader, scorers, checks, score)")
    if a["kev_move"]:
        parts.append(f"ES -> Active by the KEV rule, reason 'KEV listed {a['kev_move']}' (code, no model call), checks, score")
    if a["classify"]:
        parts.append(f"Reference reader classifies {', '.join(a['classify'])}; ES re-scored only if it is exploit evidence")
    if a["requeue"]:
        parts.append(f"overridden {', '.join(a['requeue'])} kept and re-queued (evidence-changed)")
    return "; ".join(parts) + "; PAD, HL, AS never re-scored"


def format_plan(summary: dict) -> str:
    lines = ["Refresh plan" + (" (dry run: nothing written, no model calls)" if summary.get("dry_run") else ""), "",
             f"State {summary['state_dir']}, parent snapshot {summary['parent_snapshot']}, models {', '.join(summary['models'])}",
             f"KEV: catalogue {summary['kev'].get('catalog_version')} ({summary['kev'].get('count')} entries); "
             f"newly listed corpus CVEs: {', '.join(summary['kev']['new_in_corpus']) or 'none'}",
             f"NVD: {summary['nvd'].get('records_modified', 0):,} records modified {summary['nvd'].get('start')} .. "
             f"{summary['nvd'].get('end')} ({summary['nvd'].get('windows')} window(s), {summary['nvd'].get('pages')} page(s)); "
             f"changed corpus CVEs: {', '.join(summary['nvd']['changed_in_corpus']) or 'none'}",
             "GitHub: " + (f"{summary['github']['cves_checked']} CVEs below ES Weaponized checked, "
                           f"{len(summary['github']['search_failures'])} search failures; new repositories kept for "
                           f"{summary['github']['cves_with_newly_kept_repos']} CVE(s)" if "cves_checked" in summary["github"]
                           else summary["github"].get("skipped", "not run")), ""]
    if summary.get("deferred"):
        lines += [f"Deferred (not in --cves; left for the next refresh): {', '.join(summary['deferred'])}", ""]
    if not summary["actions"]:
        return "\n".join(lines + ["No corpus CVE changed: nothing to refresh."])
    lines += ["| CVE | model | trigger | would re-score |", "|---|---|---|---|"]
    for a in summary["actions"]:
        trig = []
        for t in a["triggers"]:
            s = {"kev": lambda t: f"KEV listed {t.get('date_added')}",
                 "nvd": lambda t: f"NVD record changed ({', '.join(t.get('fields_changed') or ['lastModified'])})",
                 "github": lambda t: "GitHub: new repository " + ", ".join(r["full_name"] for r in t.get("new_repos", [])),
                 "retry": lambda t: "retry (left by an earlier refresh)"}[t["kind"]](t)
            trig.append(s + (" [SIMULATED]" if t["simulated"] else ""))
        lines.append(f"| {a['cve']} | {a['model']} | {'; '.join(trig)} | {describe(a)} |")
    return "\n".join(lines)


# --------------------------------------------------------------------------- evidence
def content_sha256(ev: Evidence) -> str:
    """Hash of what the evidence SAYS: fetch times, snapshot IDs, KEV catalogue versions and GitHub star counts
    are left out, so a re-fetch of unchanged pages gives the same hash."""
    d = ev.model_dump(mode="json", exclude={"evidence_sha256", "snapshot_id", "snapshot_date"})
    for r in d.get("references", []):
        for k in ("fetched", "render_s"):
            r["page"].pop(k, None)
    d["kev"] = {"listed": d["kev"]["listed"], "date_added": d["kev"]["date_added"]}
    pt = d.get("pointers", {})
    pt["github"] = sorted([g.get("full_name"), g.get("kept_because", "")] for g in pt.get("github", []))
    pt["github_skipped"] = sorted([g.get("full_name"), g.get("reason", "")] for g in pt.get("github_skipped", []))
    pt.pop("github_counts", None)
    return hashlib.sha256(json.dumps(d, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def new_snapshot_id(cache_root: Path, day: str) -> str:
    sid, n = f"S{day}", 1
    while (cache_root / "snapshots" / sid).exists():
        n += 1
        sid = f"S{day}-{n}"
    return sid


def build_snapshot(cfg: Config, cache_root: Path, parent_id: str, new_id: str, refresh_id: str, kev_data: dict,
                   triggers: dict[str, list[Trigger]], transport=None, sleep: Callable[[float], None] = time.sleep,
                   log: Callable[[str], None] = print) -> tuple[dict[str, Evidence], dict]:
    """Make snapshot `new_id`: new evidence for the triggered CVEs, everything else copied from the parent; sealed."""
    parent = cache_root / "snapshots" / parent_id
    if (cache_root / "snapshots" / new_id).exists():
        raise RefreshError(f"snapshot {new_id} already exists; a refresh never writes into an existing snapshot")
    res = Researcher(cfg, new_id, cache_dir=cache_root, transport=transport, sleep=sleep)
    man = res.manifest()  # creates the folder, status "building"
    pman = json.loads((parent / "manifest.json").read_text(encoding="utf-8"))
    res._update_manifest(kind="refresh", refresh_id=refresh_id, parent=parent_id,
                         parent_digest=snapshot.digest(cache_root, parent_id),
                         triggered={c: sorted({t.kind for t in ts}) for c, ts in sorted(triggers.items())},
                         simulated=sorted({c for c, ts in triggers.items() if any(t.simulated for t in ts)}))
    res.cache.write_json(kev_data, "kev.json")
    res._update_manifest(kev={"catalog_version": kev_data.get("catalogVersion", ""), "date_released": kev_data.get("dateReleased", ""),
                              "count": kev_data.get("count"), "downloaded": utc_now(),
                              "simulated_entries": [v["cveID"] for v in kev_data.get("vulnerabilities", []) if v.get("simulated")]})
    if (parent / "exploitdb.csv").exists():
        res.cache.write_bytes((parent / "exploitdb.csv").read_bytes(), "exploitdb.csv")
        res._update_manifest(exploitdb={**pman.get("exploitdb", {}), "copied_from": parent_id})
    kev_by = {v["cveID"]: v for v in kev_data.get("vulnerabilities", [])}

    def copy_file(*parts: str) -> None:
        src = parent.joinpath(*parts)
        if src.exists() and not res.cache.path(*parts).exists():
            res.cache.write_bytes(src.read_bytes(), *parts)

    new_ev: dict[str, Evidence] = {}
    researched, patched = [], []
    # 1. an NVD change (or a retry): the Researcher again, from the changed record; everything else is fetched now
    for cve, ts in sorted(triggers.items()):
        nvd = next((t for t in ts if t.kind == "nvd"), None)
        if nvd is None and not any(t.kind == "retry" for t in ts):
            continue
        if nvd is not None:
            res.cache.write_json({"fetched": utc_now(), "data": nvd.detail["record"],
                                  **({"simulated": True} if nvd.simulated else {})}, "nvd", f"{cve}.json")
        log(f"  Researcher: {cve} (NVD record changed){' [simulated change]' if nvd is not None and nvd.simulated else ''}")
        new_ev[cve] = res.research(cve)
        researched.append(cve)
    # 2. KEV and GitHub only: the parent's Evidence with the new KEV entry and the newly kept repositories
    for cve, ts in sorted(triggers.items()):
        if cve in new_ev:
            continue
        ev = Evidence.model_validate(json.loads((parent / "evidence" / f"{cve}.json").read_text(encoding="utf-8")))
        ev.snapshot_id, ev.snapshot_date = new_id, man["snapshot_date"]
        hit = kev_by.get(cve)
        ev.kev = Kev(listed=hit is not None, date_added=(hit or {}).get("dateAdded"),
                     catalog_version=kev_data.get("catalogVersion", ""), catalog_date=kev_data.get("dateReleased", ""))
        for part in ("nvd", "cverecord"):
            copy_file(part, f"{cve}.json")
        gh = next((t for t in ts if t.kind == "github"), None)
        if gh is not None:
            search = gh.detail["search"]
            res.cache.write_json({"fetched": utc_now(), "data": search}, "github_search", f"{cve}.json")
            ev.pointers.github, ev.pointers.github_counts = search["kept"], search["counts"]
            ev.pointers.github_skipped = search["skipped"]
            have = {r.url for r in ev.references}
            terms = res._terms(ev.nvd, ev.cve_record)
            published = (ev.nvd.published or "")[:10] or None
            for repo in search["kept"]:
                if repo["url"] in have:
                    continue
                log(f"  Researcher: {cve} new GitHub repository {repo['full_name']}")
                page = res.page(repo["url"], None, published)
                n = len(ev.references) + 1
                ref = Reference(id=f"R{n}", url=repo["url"], origin="github-search", page=page)
                if page.readable:
                    text = res.cache.get_text(page.sha256)
                    for k, (kind, a, b) in enumerate(make_excerpts(text, cve, terms, cfg.researcher.excerpt_chars_per_reference), 1):
                        ref.excerpts.append(Excerpt(id=f"R{n}.{k}", kind=kind, start=a, end=b, text=text[a:b]))
                ev.references.append(ref)  # appended: the passages of the earlier references keep their numbers
        else:
            copy_file("github_search", f"{cve}.json")
        ev.problems = [p for p in ev.problems if p != "no readable reference"] + \
            ([] if any(r.page.readable for r in ev.references) else ["no readable reference"])
        ev.evidence_sha256 = ev.compute_hash()
        res.cache.write_json(ev.model_dump(mode="json"), "evidence", f"{cve}.json")
        new_ev[cve] = ev
        patched.append(cve)
    # 3. every other file unchanged from the parent
    for sub in ("nvd", "cverecord", "github_search", "evidence", "pages"):
        for src in sorted((parent / sub).glob("*.json")):
            if not res.cache.path(sub, src.name).exists():
                res.cache.write_bytes(src.read_bytes(), sub, src.name)
    copy_file("rejected.json")
    digest = snapshot.seal(cache_root, new_id)
    log(f"  snapshot {new_id} sealed, digest {digest}")
    return new_ev, {"snapshot_id": new_id, "parent": parent_id, "digest": digest, "researched_again": researched,
                    "evidence_patched": patched, "copied_unchanged": len(list((parent / "evidence").glob("*.json"))) - len(new_ev)}


# --------------------------------------------------------------------------- one record
def _same_passage(pid: str, old_pm: dict, new_pm: dict, quote: str = "") -> tuple[str, str]:
    """The ID that passage `pid` of the previous evidence has in the new evidence, and a note if it moved or is gone."""
    p = old_pm.get(pid)
    if p is None:
        return pid, ""  # not a passage before either: the checks judge it as before
    exact = [k for k, q in new_pm.items() if q.url == p.url and q.text == p.text]
    if exact:
        new = pid if pid in exact else exact[0]
        return new, ("" if new == pid else f"renumbered {pid} -> {new} (same passage)")
    if quote:
        hits = [k for k, q in new_pm.items() if q.url == p.url and rules.quote_in(quote, quotable(q))] or \
               [k for k, q in new_pm.items() if rules.quote_in(quote, quotable(q))]
        if hits:
            return hits[0], f"passage {pid} changed; the quote is now in {hits[0]}"
    return pid, f"passage {pid} ({p.label}) is no longer in the evidence"


def remap_cell(cell: dict, old_pm: dict, new_pm: dict) -> tuple[dict, list[str]]:
    """Passage IDs of a carried cell, renumbered to the new evidence. A location or deployed-fix passage that was
    the quote's own passage follows the quote (C9 and C10 need them equal)."""
    out, notes = dict(cell), []
    quoted = _pid(cell.get("passage_id"))
    for f in PID_FIELDS:
        pid = _pid(cell.get(f))
        if not pid:
            continue
        if f != "passage_id" and pid == quoted:
            out[f] = out["passage_id"]
            continue
        quote = (cell.get("quote") or "") if f == "passage_id" else ""
        out[f], note = _same_passage(pid, old_pm, new_pm, quote)
        if note:
            notes.append(f"{f}: {note}")
    return out, notes


def remap_rows(rows: list[dict], ev_old: Evidence, ev_new: Evidence, old_pm: dict, new_pm: dict) -> list[dict]:
    """The stored Reference reader rows, renumbered to the new evidence (a row whose reference is gone is dropped)."""
    by_url = {r.url: r for r in ev_new.references}
    old_url = {r.id: r.url for r in ev_old.references}
    out = []
    for row in rows:
        ref = by_url.get(row.get("url"))
        if ref is None:
            continue
        r2 = {**row, "id": ref.id}
        if row.get("same_text_as"):
            twin = by_url.get(old_url.get(row["same_text_as"], ""))
            r2["same_text_as"] = twin.id if twin else row["same_text_as"]
        pid = _pid(row.get("passage_id"))
        if pid:
            r2["passage_id"], _ = _same_passage(pid, old_pm, new_pm, row.get("quote") or "")
            mine = {k: p for k, p in new_pm.items() if p.ref_id == ref.id}
            ok, _ = rules.quote_in_passage(row.get("quote") or "", r2["passage_id"], mine)
            r2["quote_verified"] = bool(row.get("quote_verified")) and ok
        out.append(r2)
    return out


def exploit_evidence(row: dict) -> bool:
    """A Reference reader row that can raise ES: a verified quote, and exploit code, a procedure, a demonstration,
    a reproducer or a reported result."""
    supported = row.get("category") != "source-unread" and bool(row.get("quote_verified"))
    return supported and (row["category"] in EXPLOIT_CATEGORIES or bool(row.get("result_reported")))


def load_evidence(cache_root: Path, snapshot_id: str, cve: str) -> Optional[Evidence]:
    p = Path(cache_root) / "snapshots" / snapshot_id / "evidence" / f"{cve}.json"
    return Evidence.model_validate(json.loads(p.read_text(encoding="utf-8"))) if p.exists() else None


def _page_sha(pid: str, pm: dict, ev: Evidence) -> str:
    p = pm.get(_pid(pid))
    if p is None or p.ref_id == "NVD":
        return ""
    return next((r.page.sha256 for r in ev.references if r.id == p.ref_id), "")


def refresh_record(old: Record, ev_old: Evidence, ev_new: Evidence, act: dict, client, ctx: Context, cfg: Config,
                   overrides: list[dict], meta: dict) -> tuple[Record, list[dict]]:
    """Refresh one stored record against new evidence. Returns the new record and its log events. Raises
    RefreshFailed if a model call failed (the caller keeps the stored record)."""
    old_pm, new_pm = passage_map(ev_old), passage_map(ev_new)
    keep = old.model_copy(deep=True)
    remap_notes = []
    for d in DIMS:
        cell, notes = remap_cell(getattr(keep, d).model_dump(), old_pm, new_pm)
        setattr(keep, d, CELLS[d](**cell))
        remap_notes += [f"{d} {n}" for n in notes]
    keep.reference_table = remap_rows(keep.reference_table, ev_old, ev_new, old_pm, new_pm)
    rows = keep.reference_table
    rerun: tuple[str, ...] = tuple(act["rescore"])
    classified: list[dict] = []
    scored: Optional[Record] = None
    kev_basis = ""
    ov = review.overrides_for(old, overrides)

    if act["rejected"]:
        rec = _record_shell(ev_new, SimpleNamespace(model_key=old.model), ctx)
        rec.status, rec.is_reference_cve = "rejected", old.is_reference_cve
    else:
        if act["classify"]:  # the Reference reader classifies each new repository before it can change ES
            have = {r.get("url") for r in rows}
            for ref in [r for r in ev_new.references if r.url not in have and r.origin == "github-search"]:
                row = classify_reference(client, ctx.rubric, ev_new, ref, cfg.prompt.reader_excerpt_chars)
                if row.get("failed"):
                    raise RefreshFailed(f"Reference reader failed on {ref.url}: {row.get('unreadable_reason')}")
                classified.append(row)
            rows = rows + classified
            if any(exploit_evidence(r) for r in classified):
                rerun = ("ES",)
        if rerun:
            scored = score_cve(ev_new, client, ctx, keep=keep.model_copy(update={"reference_table": rows}), rerun=rerun,
                               reader_rows=rows if act["classify"] else None)
            if scored.status == "failed":
                raise RefreshFailed(scored.failure)
            if "ES" in rerun:
                rows = scored.reference_table
        rec = _record_shell(ev_new, SimpleNamespace(model_key=old.model), ctx)
        for d in DIMS:
            src = scored if (scored is not None and d in rerun) else keep
            setattr(rec, d, getattr(src, d).model_copy(deep=True))
            if d in rerun:
                getattr(rec, d).source = "refresh"
        rec.reference_table = rows
        rec.rule_adjustments = [a for a in keep.rule_adjustments if a.get("dim") not in rerun] + \
            ([a for a in scored.rule_adjustments if a.get("dim") in rerun] if scored else [])
        # the critic ran on the earlier labels; its findings on a re-scored dimension no longer apply
        rec.critic_findings = [f for f in old.critic_findings if f.get("dimension") not in rerun]
        rec.arbitration = [a for a in old.arbitration if a.get("dimension") not in rerun]
        rec.rescored = [x for x in old.rescored if x.get("dimension") not in rerun]
        rec.critic_mode = old.critic_mode
        rec.scorer_letters = {**{d: v for d, v in old.scorer_letters.items() if d not in rerun},
                              **({d: scored.scorer_letters[d] for d in rerun if d in scored.scorer_letters} if scored else {})}
        rec.is_reference_cve, rec.cost_usd = old.is_reference_cve, old.cost_usd
        src = scored or old
        rec.temperature_used, rec.temperature_requested, rec.temperature_note = \
            src.temperature_used, src.temperature_requested, src.temperature_note
        look = rules.es_lookup(ev_new, cfg)
        if rec.ES.letter and "ES" not in rerun and "ES" not in ov:  # the lookups (KEV) on an ES cell that was not re-scored
            es = rec.ES.model_dump()
            adj = rules.apply_es_lookups(es, ev_new, rows, cfg)
            if adj:
                es["reason"] = rules.assemble_es_reason(es)
                es["source"] = "refresh"
                es.pop("label_status", None)
                rec.ES = ESCell(**es)
                rec.rule_adjustments = rec.rule_adjustments + adj
                kev_basis = next((a["basis"] for a in adj if a.get("rule") == "lookup"), "")
        if rec.ES.letter:
            rec.ES.capec_context, rec.ES.pointers = ev_new.capec_context.get("text", ""), _pointers(ev_new, look)
        rec.check_failures = rules.run_checks({d: getattr(rec, d).model_dump() for d in DIMS if getattr(rec, d).letter},
                                              ev_new, rows, cfg)
        rec.final_letters = {d: getattr(rec, d).letter for d in DIMS if getattr(rec, d).letter}

    changed = content_sha256(ev_old) != content_sha256(ev_new)
    requeue = [d for d in act["requeue"] if changed]
    rec.review_reasons = [r for r in old.review_reasons if r.endswith(":evidence-changed")] + \
        [f"{d}:evidence-changed" for d in requeue if f"{d}:evidence-changed" not in old.review_reasons]
    entry = {"time": utc_now(), "refresh_id": meta["refresh_id"], "run_id": ctx.run_id, "previous_run_id": old.run_id,
             "snapshot_old": ev_old.snapshot_id, "snapshot_new": ev_new.snapshot_id,
             "triggers": act["triggers"], "rescored": list(rerun), "kev_move": bool(kev_basis),
             "classified": [{"url": r["url"], "category": r["category"], "quote_verified": r["quote_verified"]} for r in classified],
             "requeued": requeue, "passage_renumbering": remap_notes, "checks": CHECKS_RUN}
    rec.refresh_history = old.refresh_history + [entry]
    rec = review.finalize(rec, cfg, overrides)

    # ---- the log
    ev_hashes = {"snapshot_old": ev_old.snapshot_id, "snapshot_new": ev_new.snapshot_id,
                 "evidence_sha256_old": ev_old.evidence_sha256, "evidence_sha256_new": ev_new.evidence_sha256,
                 "content_sha256_old": content_sha256(ev_old), "content_sha256_new": content_sha256(ev_new)}
    base = {"time": utc_now(), "refresh_id": meta["refresh_id"], "run_id": ctx.run_id, "cve": rec.cve, "model": rec.model,
            "triggers": [t["kind"] + (" (simulated)" if t["simulated"] else "") for t in act["triggers"]],
            "simulated": act["simulated"]}
    events = []
    for d in DIMS:
        o, n, cell = getattr(old, d).letter, getattr(rec, d).letter, getattr(rec, d)
        hashes = {**ev_hashes, "quote_page_sha256": _page_sha(cell.passage_id, new_pm, ev_new)}
        if d in requeue:
            events.append({**base, "event": "requeued", "dimension": d, "old_letter": o, "new_letter": n,
                           "reason": "evidence-changed: reviewer override kept, cell back in the review queue",
                           "evidence": hashes})
        if o != n:
            why = kev_basis if (d == "ES" and kev_basis) else cell.reason
            events.append({**base, "event": "letter-changed", "dimension": d, "old_letter": o, "new_letter": n,
                           "reason": why, "evidence": hashes})
        elif d in rerun:
            events.append({**base, "event": "rescored-unchanged", "dimension": d, "old_letter": o, "new_letter": n,
                           "reason": cell.reason, "evidence": hashes})
    for row in classified:
        events.append({**base, "event": "classified", "dimension": "ES", "old_letter": old.ES.letter, "new_letter": rec.ES.letter,
                       "reason": f"Reference reader: {row['url']} is {row['category']} (quote verified: "
                                 f"{str(row['quote_verified']).lower()}); "
                                 + ("ES re-scored" if "ES" in rerun else "not exploit evidence, ES not re-scored"),
                       "evidence": {**ev_hashes, "reference_page_sha256": next(
                           (r.page.sha256 for r in ev_new.references if r.url == row["url"]), "")}})
    events.append({**base, "event": "record", "dimension": "record", "old_letter": None, "new_letter": None,
                   "reason": "; ".join(filter(None, [f"re-scored {', '.join(rerun)}" if rerun else "",
                                                     f"ES lookup: {kev_basis}" if kev_basis else "",
                                                     "rejected by NVD" if act["rejected"] else "",
                                                     f"checks {CHECKS_RUN} re-run and score recomputed"])),
                   "old_hscore": old.hscore, "new_hscore": rec.hscore, "old_vector": old.vector, "new_vector": rec.vector,
                   "old_status": old.status, "new_status": rec.status,
                   "check_failures": [f"{f['check']} {f['dim']}" for f in rec.check_failures],
                   "passage_renumbering": remap_notes, "evidence": ev_hashes})
    return rec, events


def append_log(path: Path, events: list[dict]) -> None:
    with Path(path).open("a", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")


# --------------------------------------------------------------------------- cost
def _chars(msgs: list[dict]) -> int:
    return sum(len(p.get("text", "")) for m in msgs for p in m.get("parts", [])) + sum(len(m.get("content") or "") for m in msgs)


def estimate_cost(cfg: Config, model: str, acts: list[dict], ev_old: dict, ev_new: dict, rubric, doc) -> dict:
    """An upper estimate of the model calls (prompt characters / 3 tokens, 2,000 output tokens per call, no cache)."""
    calls, chars = 0, 0

    def add(msgs):
        nonlocal calls, chars
        calls, chars = calls + 1, chars + _chars(msgs)

    for a in acts:
        ev = ev_new.get(a["cve"])
        if a["model"] != model or a["skip"] or ev is None or ev.rejected:
            continue
        dims = list(a["rescore"])
        if "ES" in dims:
            seen = set()
            for r in ev.references:
                if r.page.readable and r.excerpts and r.page.text_sha256 not in seen:
                    seen.add(r.page.text_sha256)
                    add(reader_messages(rubric, ev, r, cfg.prompt.reader_excerpt_chars))
        if a["classify"]:
            old_urls = {r.url for r in ev_old[a["cve"]].references}
            for r in ev.references:
                if r.url not in old_urls and r.page.readable and r.excerpts:
                    add(reader_messages(rubric, ev, r, cfg.prompt.reader_excerpt_chars))
            dims = sorted(set(dims) | {"ES"})  # if a new repository is exploit evidence
        for d in dims:
            add(scorer_messages(d, rubric, doc, ev, list_name=cfg.prompt.fewshot_list,
                                excerpt_budget=cfg.prompt.target_excerpt_chars))
    name = cfg.models[model].name
    price = LIST_PRICES.get(name)
    usd = 0.0 if price is None else (chars / 3 * price["input"] + calls * 2000 * price["output"]) / 1e6
    return {"calls": calls, "prompt_chars": chars, "usd": round(usd, 4),
            "price": price or "no list price (cost counted as 0)"}


def spent(cfg: Config, model: str, calls_path: Path) -> dict:
    t = summarise_calls(cfg, calls_path)["total"]
    return {**{k: t[k] for k in ("calls", "input_tokens", "cached_input_tokens", "output_tokens")},
            "usd": round(list_cost(cfg.models[model].name, t["input_tokens"], t["cached_input_tokens"], t["output_tokens"]), 4)}


# --------------------------------------------------------------------------- one refresh
def run(cfg: Config, *, state_dir: Path, cache_root: Optional[Path] = None, models: Optional[list[str]] = None,
        dry_run: bool = False, github: str = "auto", cves: Optional[list[str]] = None, simulate_kev: tuple = (),
        simulate_nvd: tuple = (), max_cost_usd: Optional[float] = None, out_root: Optional[Path] = None,
        client_factory: Optional[Callable] = None, transport=None, sleep: Callable[[float], None] = time.sleep,
        now: Optional[datetime] = None, log: Callable[[str], None] = print) -> dict:
    """One refresh. With dry_run, nothing is written anywhere and no model is called."""
    from . import fewshot  # noqa: PLC0415 (heavy imports only when scoring)
    from .leak_guard import LeakGuard
    from .llm import LLMClient, check_models, new_run_id
    from .rubric import load_rubric

    state_dir = Path(state_dir)
    cache_root = Path(cache_root or ROOT / "cache")
    out_root = Path(out_root or ROOT / "output")
    if (simulate_kev or simulate_nvd) and (state_dir.resolve() == (ROOT / "state").resolve()
                                           or cache_root.resolve() == (ROOT / "cache").resolve()):
        raise RefreshError("simulated triggers are for tests only: run them on copies (--state-dir and --cache-dir), "
                           "never on state/ or cache/")
    if github not in ("auto", "yes", "no"):
        raise RefreshError("--github must be auto, yes or no")
    models = refresh_models(cfg, models)
    store = Store(state_dir)
    st = load_state(state_dir, cfg, models)
    parent_id = st["snapshot"]
    parent = cache_root / "snapshots" / parent_id
    if not (parent / "evidence").is_dir():
        raise RefreshError(f"the state's snapshot {parent_id} is not in {cache_root / 'snapshots'}")
    corpus = sorted(p.stem for p in (parent / "evidence").glob("CVE-*.json"))
    restrict = set(cves or [])
    now = now or _now()
    t_start = time.monotonic()
    log(f"refresh of {state_dir} against snapshot {parent_id} ({len(corpus)} CVEs), models {', '.join(models)}"
        + (" -- DRY RUN" if dry_run else ""))

    with tempfile.TemporaryDirectory(prefix="hscore-refresh-") as tmp:
        http = Researcher(cfg, "REFRESH-CHECK", cache_dir=Path(tmp), transport=transport, sleep=sleep)
        # 1. KEV
        status, kev_now = http._get_json(KEV_URL)
        if kev_now is None:
            raise RefreshError(f"could not download the CISA KEV catalogue (HTTP {status})")
        kev_now = copy.deepcopy(kev_now)
        sim_kev = set()
        for spec in simulate_kev:
            c, _, date = spec.partition(":")
            kev_now["vulnerabilities"].append({"cveID": c, "dateAdded": date or now.strftime("%Y-%m-%d"),
                                               "vendorProject": "(simulated)", "product": "(simulated)",
                                               "vulnerabilityName": "simulated KEV listing (refresh test)", "simulated": True})
            sim_kev.add(c)
        listed = {c: bool((json.loads((parent / "evidence" / f"{c}.json").read_text(encoding="utf-8")).get("kev") or {}).get("listed"))
                  for c in corpus}
        kev_tr = kev_triggers(kev_now, listed, set(corpus), sim_kev)
        # 2. NVD
        if st["nvd_checked_until"]:
            start = _parse(st["nvd_checked_until"])
        else:
            fetched = [json.loads(p.read_text(encoding="utf-8")).get("fetched") for p in (parent / "nvd").glob("CVE-*.json")]
            start = min(_parse(f) for f in fetched if f) if any(fetched) else _parse(json.loads(
                (parent / "manifest.json").read_text(encoding="utf-8"))["created"])
        modified, nvd_stats = nvd_modified(http, start, now, cfg.refresh.nvd_max_window_days,
                                           os.environ.get("NVD_API_KEY", "").strip(), log)
        sim_nvd = set()
        for spec in simulate_nvd:
            c, _, path = spec.partition("=")
            modified[c] = json.loads(Path(path).read_text(encoding="utf-8"))
            sim_nvd.add(c)
        nvd_tr = nvd_triggers(parent, modified, corpus, sim_nvd)
        # 3. GitHub
        due = github == "yes" or (github == "auto" and (not st["github_checked"] or now - _parse(st["github_checked"])
                                                        >= timedelta(days=cfg.refresh.github_every_days)))
        gh_tr, gh_stats = [], {"skipped": "not due (github_every_days)" if github == "auto" else "--github no"}
        if due:
            below = [c for c in corpus if (not restrict or c in restrict) and any(
                (r := store.load(m, c)) is not None and r.ES.letter in ("T", "D") for m in models)]
            gh_tr, gh_stats = github_triggers(cfg, parent, below, Path(tmp) / "github", transport, sleep, log)

    triggers: dict[str, list[Trigger]] = {}
    for t in kev_tr + nvd_tr + gh_tr:
        triggers.setdefault(t.cve, []).append(t)
    for c, kinds in st["pending"].items():  # left by an earlier refresh: researched and re-scored again in full
        if not any(t.kind == "nvd" for t in triggers.get(c, [])):
            triggers.setdefault(c, []).append(Trigger(c, "retry", {"left_by": kinds}))
    deferred = sorted(c for c in triggers if restrict and c not in restrict)
    triggers = {c: ts for c, ts in triggers.items() if not restrict or c in restrict}
    overrides = review.load_overrides(state_dir / "overrides.jsonl")
    actions = plan(triggers, models, store, overrides)
    summary = {"dry_run": dry_run, "state_dir": str(state_dir), "parent_snapshot": parent_id, "models": models,
               "kev": {"catalog_version": kev_now.get("catalogVersion"), "count": kev_now.get("count"),
                       "new_in_corpus": [t.cve + (" (simulated)" if t.simulated else "") for t in kev_tr]},
               "nvd": {**nvd_stats, "changed_in_corpus": [t.cve + (" (simulated)" if t.simulated else "") for t in nvd_tr]},
               "github": gh_stats, "deferred": deferred, "actions": actions,
               "triggers": {c: [t.summary() for t in ts] for c, ts in triggers.items()}}
    if dry_run:
        log(format_plan(summary))
        return summary

    # ---- the real run
    log(format_plan(summary))
    checked = {"nvd_checked_until": _iso(now) if not restrict else st["nvd_checked_until"],
               "github_checked": _iso(now) if (due and not restrict) else st["github_checked"]}
    if not triggers:
        st.update(checked)
        st["refreshes"].append({"time": _iso(now), "snapshot": parent_id, "triggers": 0, "note": "nothing changed"})
        save_state(state_dir, st)
        return {**summary, "snapshot": None}

    refresh_id = new_run_id("refresh")
    new_id = new_snapshot_id(cache_root, now.strftime("%Y%m%d"))
    t_build = time.monotonic()
    ev_new, snap_info = build_snapshot(cfg, cache_root, parent_id, new_id, refresh_id, kev_now, triggers,
                                       transport, sleep, log)
    build_s = time.monotonic() - t_build
    ev_parent = {c: load_evidence(cache_root, parent_id, c) for c in triggers}
    rubric = load_rubric(cfg.path(cfg.rubric.path), cfg.rubric.version)
    doc = fewshot.load(cfg.path("data/fewshot/examples_v2.json"))
    cap = cfg.refresh.max_cost_usd if max_cost_usd is None else max_cost_usd
    estimates = {m: estimate_cost(cfg, m, actions, ev_parent, ev_new, rubric, doc) for m in models}
    total_est = sum(e["usd"] for e in estimates.values())
    log(f"estimated model cost (upper bound, list prices): ${total_est:.4f} for "
        f"{sum(e['calls'] for e in estimates.values())} call(s); limit ${cap:.2f}")
    pending = dict(st["pending"])
    for c in triggers:
        pending.pop(c, None)
    if total_est > cap:
        st["snapshots_unused"] = st.get("snapshots_unused", []) + [new_id]
        save_state(state_dir, st)
        raise CostLimit(f"the estimated model cost ${total_est:.4f} exceeds the limit ${cap:.2f} "
                        f"(refresh.max_cost_usd or --max-cost-usd): nothing was re-scored. Snapshot {new_id} was built "
                        "and sealed but is not used; the state's snapshot and check times are unchanged.")

    sheet = cfg.path(cfg.inputs.reference_sheet)
    guard = None
    log_path = state_dir / LOG_FILE
    results, runs = [], {}
    for m in models:
        run_id = new_run_id(f"refresh_{m}")
        run_dir = out_root / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        if client_factory is not None:
            client = client_factory(m, run_id, run_dir)
        else:
            guard = guard or LeakGuard.from_sources(sheet, rubric.text, cfg.inputs.tuning_count, cfg.inputs.eval_count)
            needs_model = any(a["model"] == m and not a["skip"] and (a["rescore"] or a["classify"]) for a in actions)
            if needs_model:
                check_models(cfg, [m], run_dir)
            client = LLMClient(cfg, m, run_id, run_dir, guard)
        ctx = Context(cfg, rubric, doc, run_id, overrides=overrides, review=False)
        meta = {"refresh_id": refresh_id}
        t1 = time.monotonic()
        for a in [a for a in actions if a["model"] == m]:
            if a["skip"]:
                results.append({"cve": a["cve"], "model": m, "result": "skipped", "why": a["skip"]})
                continue
            used = spent(cfg, m, run_dir / "calls.jsonl")["usd"]
            if used > cap:
                pending[a["cve"]] = sorted({t["kind"] for t in a["triggers"]})
                results.append({"cve": a["cve"], "model": m, "result": "stopped", "why": f"cost limit ${cap:.2f} reached"})
                continue
            old = store.load(m, a["cve"])
            # compare with the evidence this record was scored on (its own snapshot), not just the parent's copy
            before = load_evidence(cache_root, old.snapshot_id, a["cve"]) if old.snapshot_id else None
            before = before or ev_parent[a["cve"]]
            try:
                rec, events = refresh_record(old, before, ev_new[a["cve"]], a, client, ctx, cfg, overrides, meta)
            except RefreshFailed as e:
                pending[a["cve"]] = sorted({t["kind"] for t in a["triggers"]})
                append_log(log_path, [{"time": utc_now(), "refresh_id": refresh_id, "run_id": run_id, "cve": a["cve"],
                                       "model": m, "event": "refresh-failed", "dimension": "record", "old_letter": None,
                                       "new_letter": None, "reason": str(e)[:300], "simulated": a["simulated"],
                                       "evidence": {"snapshot_old": parent_id, "snapshot_new": new_id}}])
                results.append({"cve": a["cve"], "model": m, "result": "failed", "why": str(e)[:300]})
                log(f"  {a['cve']} {m}: refresh failed ({str(e)[:160]}); the stored record is kept, retried next time")
                continue
            store.save(rec, event="refresh", note=f"{refresh_id}: " + describe(a))
            append_log(log_path, events)
            results.append({"cve": a["cve"], "model": m, "result": "refreshed", "events": len(events),
                            "letters_old": old.letters(), "letters_new": rec.letters(), "hscore_old": old.hscore,
                            "hscore_new": rec.hscore, "status_old": old.status, "status_new": rec.status,
                            "review_reasons": rec.review_reasons})
            lo, ln = old.letters(), rec.letters()
            moves = " ".join(f"{d}:{lo[d] or '-'}->{ln[d] or '-'}" for d in DIMS)
            log(f"  {a['cve']} {m}: {moves}; H-SCORE {old.hscore} -> {rec.hscore}; status {old.status} -> {rec.status}")
        runs[m] = {"run_id": run_id, "run_dir": str(run_dir), "score_s": round(time.monotonic() - t1, 1),
                   "estimate": estimates[m], "spent": spent(cfg, m, run_dir / "calls.jsonl")}

    st.update(checked)
    st["snapshot"], st["pending"] = new_id, pending
    st["refreshes"].append({"time": _iso(now), "refresh_id": refresh_id, "parent": parent_id, "snapshot": new_id,
                            "digest": snap_info["digest"], "triggers": {c: [t.kind for t in ts] for c, ts in triggers.items()},
                            "simulated": sorted(c for c, ts in triggers.items() if any(t.simulated for t in ts)),
                            "runs": {m: r["run_id"] for m, r in runs.items()}})
    save_state(state_dir, st)
    out = {**summary, "refresh_id": refresh_id, "snapshot": snap_info, "results": results, "runs": runs,
           "timing": {"total_s": round(time.monotonic() - t_start, 1), "snapshot_build_s": round(build_s, 1)},
           "cost_usd": round(sum(r["spent"]["usd"] for r in runs.values()), 4)}
    for m, r in runs.items():
        Path(r["run_dir"], "refresh_manifest.json").write_text(json.dumps(out, indent=1, default=str), encoding="utf-8")
    log(f"refresh {refresh_id}: snapshot {new_id} (parent {parent_id}); "
        + ", ".join(f"{k} {sum(x['result'] == k for x in results)}" for k in ("refreshed", "skipped", "failed", "stopped"))
        + f"; model cost ${out['cost_usd']:.4f} at list prices; {out['timing']['total_s']:.0f} s")
    return out
