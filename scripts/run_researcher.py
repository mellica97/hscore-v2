#!/usr/bin/env python
"""Run the Researcher (no LLM) and write a report.

    python scripts/run_researcher.py --set tuning          # the 21 tuning CVEs
    python scripts/run_researcher.py --cves CVE-2022-28383 CVE-2019-9536
    python scripts/run_researcher.py --check-rejected      # NVD status of every corpus CVE
    add --refresh-evidence --snapshot <new ID> to re-fetch everything into a NEW snapshot. It is refused
    for a snapshot that already exists: an existing snapshot is never written again (see snapshot.py).
    A sealed snapshot (such as the pinned S20261111) is read-only, so this script then only reads it.
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore.config import ROOT, load_config  # noqa: E402
from hscore.llm import new_run_id  # noqa: E402
from hscore.reference_sheet import eval_ids, load_corpus, load_reference, tuning_set  # noqa: E402
from hscore.researcher import Researcher  # noqa: E402

_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def _short(text: str, n: int = 320) -> str:
    t = " ".join(text.split())
    return t if len(t) <= n else t[:n] + " ..."


def report(evs, evals: set[str]) -> str:
    out = ["# Researcher report", ""]
    tot = collections.Counter()
    reasons = collections.Counter()
    out += ["| CVE | refs | readable | via archive | unreadable (reasons) | excerpts | CAPEC context | KEV | other eval CVEs named |",
            "|---|---|---|---|---|---|---|---|---|"]
    for ev in evs:
        if ev.rejected:
            out.append(f"| {ev.cve} | REJECTED by NVD | | | | | | | |")
            continue
        r = ev.references
        ok = [x for x in r if x.page.readable]
        bad = collections.Counter(x.page.unreadable_reason for x in r if not x.page.readable)
        arch = sum(x.page.via_archive for x in r)
        named = sorted({m.upper() for m in _CVE.findall(ev.all_text())} & evals - {ev.cve})
        tot.update(refs=len(r), readable=len(ok), archive=arch, leak=bool(named))
        reasons.update(bad)
        out.append(f"| {ev.cve} | {len(r)} | {len(ok)} | {arch} | "
                   f"{sum(bad.values())} ({', '.join(f'{k}: {v}' for k, v in sorted(bad.items())) or '-'}) | "
                   f"{sum(len(x.excerpts) for x in r)} | {ev.capec_context.get('text', '')} | "
                   f"{'yes' if ev.kev.listed else 'no'} | {', '.join(named) or '-'} |")
    out += ["", f"Totals: {tot['refs']} references, {tot['readable']} readable ({tot['archive']} via the web archive), "
                f"{tot['refs'] - tot['readable']} unreadable ({dict(sorted(reasons.items()))}). "
                f"CVEs whose evidence names another eval CVE: {tot['leak']}.", ""]
    for ev in evs:
        if ev.rejected:
            continue
        out += [f"## {ev.cve}", "",
                f"- NVD status: {ev.nvd.vuln_status}; last modified {ev.nvd.last_modified}; CNA: {ev.nvd.source_identifier}",
                f"- CVSS v3: {ev.nvd.cvss_v3 or 'none'}",
                f"- CVSS v4: {ev.nvd.cvss_v4 or 'none'}",
                f"- Vectors: " + "; ".join(f"{c.vector} [{c.source}, {c.source_kind}, {c.record}]" for c in ev.nvd.cvss),
                f"- CWEs: {', '.join(c['id'] for c in ev.nvd.cwes) or 'none'}",
                f"- {ev.capec_context.get('text', '')}",
                f"- KEV: {'listed ' + str(ev.kev.date_added) if ev.kev.listed else 'not listed'} (catalogue {ev.kev.catalog_version})",
                f"- CPE fixed versions (up to, excluding): "
                + (", ".join(sorted({f'{c.criteria.split(':')[4]} < {c.version_end_excluding}' for c in ev.nvd.cpe if c.version_end_excluding})) or "none"),
                f"- Pointers: GitHub search {ev.pointers.github_counts}; Exploit-DB entries {len(ev.pointers.exploitdb)}; "
                f"NVD Exploit-tagged refs {len(ev.pointers.nvd_exploit_tagged)}; SSVC exploitation: {ev.cve_record.ssvc_exploitation}",
                f"- Problems: {', '.join(ev.problems) or 'none'}", "", "References:"]
        for r in ev.references:
            p = r.page
            state = ("readable" + (" (web-archive copy)" if p.via_archive else "")) if p.readable \
                else f"UNREADABLE: {p.unreadable_reason}" + (f" [{p.detail}]" if p.detail else "")
            out.append(f"- {r.id} [{r.origin}] {r.url} -> HTTP {p.http_status}, {state}, "
                       f"{p.text_chars} chars, {len(r.excerpts)} excerpt(s), sha256 {p.sha256[:12] or '-'}")
        samples = [e for r in ev.references for e in r.excerpts]
        samples = ([e for e in samples if "cve-id" in e.kind or "section" in e.kind] or samples)[:2]
        out += ["", "Sample excerpts:"]
        urls = {e.id.split(".")[0]: r.url for r in ev.references for e in r.excerpts}
        out += [f"- `{e.id}` ({e.kind}, chars {e.start}-{e.end}, {urls[e.id.split('.')[0]]}): \"{_short(e.text)}\""
                for e in samples] or ["- (none: no readable reference)"]
        out.append("")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--set", choices=["tuning"], help="run on the 21 tuning CVEs")
    ap.add_argument("--cves", nargs="*", default=[])
    ap.add_argument("--check-rejected", action="store_true", help="read NVD status for every corpus CVE")
    ap.add_argument("--snapshot", default=None)
    ap.add_argument("--refresh-evidence", action="store_true",
                    help="re-fetch everything; only into a snapshot ID that does not exist yet")
    a = ap.parse_args(argv)

    cfg = load_config()
    refs = load_reference(cfg.path(cfg.inputs.reference_sheet), cfg.inputs.tuning_count, cfg.inputs.eval_count)
    corpus = load_corpus(cfg.path(cfg.inputs.corpus), cfg.inputs.corpus_count, {c.cve for c in refs})
    res = Researcher(cfg, a.snapshot, refresh=a.refresh_evidence)
    out_dir = ROOT / "output" / new_run_id("researcher")
    out_dir.mkdir(parents=True, exist_ok=True)

    if a.check_rejected:
        status = collections.Counter()
        rejected, missing = [], []
        for i, cve in enumerate(corpus, 1):
            rec = res.nvd_record(cve)
            s = rec.get("vulnStatus", "?") if rec else "NOT FOUND"
            status[s] += 1
            if s == "Rejected":
                rejected.append(cve)
            if rec is None:
                missing.append(cve)
            if i % 100 == 0:
                print(f"  {i}/{len(corpus)} NVD records read", flush=True)
        res.cache.write_json({"rejected": rejected, "not_found": missing, "status_counts": dict(status)}, "rejected.json")
        print(f"NVD status of the {len(corpus)} corpus CVEs: {dict(status)}")
        print(f"Rejected: {rejected or 'none'}; not found in NVD: {missing or 'none'}")

    cves = list(a.cves) + ([c.cve for c in tuning_set(refs)] if a.set == "tuning" else [])
    if cves:
        evs = []
        for cve in cves:
            ev = res.research(cve)
            evs.append(ev)
            print(f"  {cve}: {len(ev.references)} refs, {sum(r.page.readable for r in ev.references)} readable, "
                  f"evidence {ev.evidence_sha256[:12]}", flush=True)
        (out_dir / "researcher_report.md").write_text(report(evs, eval_ids(refs)), encoding="utf-8")
        with (out_dir / "github_search_log.jsonl").open("w", encoding="utf-8") as f:
            for e in evs:  # 'classified' is filled in by the Reference reader run (Phase 4)
                f.write(json.dumps({"cve": e.cve, **e.pointers.github_counts, "classified": None,
                                    "kept_repos": [g["full_name"] for g in e.pointers.github],
                                    "skipped": [{"repo": g["full_name"], "reason": g["reason"]}
                                                for g in e.pointers.github_skipped]}) + "\n")
        (out_dir / "evidence_hashes.json").write_text(
            json.dumps({e.cve: e.evidence_sha256 for e in evs}, indent=1), encoding="utf-8")
        print(f"report: {out_dir / 'researcher_report.md'}")
    print(f"snapshot {res.snapshot_id} ({res.manifest()['snapshot_date']}); network calls this run: {res.network_calls}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
