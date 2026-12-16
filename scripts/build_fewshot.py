#!/usr/bin/env python
"""Build data/fewshot/examples_v2.json from the 21 tuning CVEs and report on it.

Also writes:
  data/fewshot/quote_fixes.csv        proposed verbatim replacements for non-verbatim example quotes.
                                      Put "yes" in the `approved` column (and edit `proposed_quote` if you
                                      wish) to have the builder use a row. Approved rows are kept on rebuild.
  data/fewshot/reason_quote_check.csv every quoted passage in an example reason that is not in its Evidence.

    python scripts/build_fewshot.py            # uses the pinned evidence snapshot (cached)
    python scripts/build_fewshot.py --check    # only verify the stored file's hash
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore import fewshot  # noqa: E402
from hscore.config import ROOT, load_config  # noqa: E402
from hscore.leak_guard import LeakGuard  # noqa: E402
from hscore.llm import new_run_id  # noqa: E402
from hscore.reference_sheet import load_reference, tuning_set  # noqa: E402
from hscore.researcher import Researcher  # noqa: E402
from hscore.rubric import load_rubric  # noqa: E402
from hscore.schema import DIMS  # noqa: E402

OUT = "data/fewshot/examples_v2.json"
FIXES = "data/fewshot/quote_fixes.csv"
REASONS = "data/fewshot/reason_quote_check.csv"


def report(doc, fix_rows, reason_missing, guard) -> str:
    ex = doc["examples"]
    out = ["# Few-shot build report", "",
           f"- File: `{OUT}`, sha256 `{doc['sha256']}`",
           f"- Examples: {len(ex)} tuning CVEs x 5 dimensions; rubric {doc['rubric_version']}; snapshot {doc['snapshot_id']}", ""]
    stat = collections.Counter(e["outputs"][d]["sheet_quote_status"] for e in ex for d in DIMS)
    shown = collections.Counter(e["outputs"][d]["quote_basis"] for e in ex for d in DIMS)
    out += ["## Example quotes", "",
            f"Sheet quotes against the fresh Evidence ({sum(stat.values())}): " + ", ".join(f"{k}: {v}" for k, v in sorted(stat.items())), "",
            "Quote field in the examples: " + ", ".join(f"{k}: {v}" for k, v in sorted(shown.items())), "",
            f"`{FIXES}`: {len(fix_rows)} non-verbatim cells; {sum(bool(r['proposed_quote']) for r in fix_rows)} with a proposed "
            f"replacement, {sum(not r['proposed_quote'] for r in fix_rows)} blank; "
            f"{sum(fewshot._approved(r) for r in fix_rows)} approved so far.", "",
            "| Dim | cells to fix | proposed | blank |", "|---|---|---|---|"]
    for d in DIMS:
        rows = [r for r in fix_rows if r["dim"] == d]
        out.append(f"| {d} | {len(rows)} | {sum(bool(r['proposed_quote']) for r in rows)} | {sum(not r['proposed_quote'] for r in rows)} |")
    out += ["", "## Quoted passages in example reasons that are not in the Evidence", "",
            f"{len(reason_missing)} passage(s); full list in `{REASONS}`.", "", "| CVE | Dim | Passage |", "|---|---|---|"]
    out += [f"| {m['cve']} | {m['dim']} | {' '.join(m['passage'].split())[:200].replace('|', '/')} |" for m in reason_missing]
    out += ["", "## Proposed example lists (`core`)", "",
            "| Dim | n | CVEs (level) | levels and distinctions not covered |", "|---|---|---|---|"]
    by = {e["cve"]: e for e in ex}
    for d in DIMS:
        lst = doc["lists"]["core"][d]
        out.append(f"| {d} | {len(lst)} | " + ", ".join(f"{c} ({by[c]['outputs'][d]['letter']})" for c in lst)
                   + f" | {', '.join(doc['core_uncovered'][d]) or 'none'} |")
    lost = [f"{e['cve']} {d}: {e['outputs'][d]['quote_basis']}" for e in ex for d in DIMS
            if e["outputs"][d]["quote_basis"].startswith("omitted:")]
    out += ["", "## Approved quotes that could not be used", "", *([f"- {x}" for x in lost] or ["- none"])]
    stale = [x for e in ex for x in e.get("stale_fix_rows", [])]
    out += ["", "## Reviewed quote-fix rows whose sheet cell has changed since review (proposed again, not used)", "",
            *([f"- {x['cve']} {x['dim']} (was approved: {x['approved'] or 'no'}): the sheet's quote is now "
               f"{' '.join(x['sheet_now'].split())[:160]!r}" for x in stale] or ["- none"])]
    out += ["", "## Examples not eligible for the `core` lists", "",
            *([f"- {d} {c}: {why}" for d in DIMS for c, why in doc["core_ineligible"][d].items()] or ["- none"])]
    out += ["", "## Size of the example inputs (characters)", "", "| Dim | min | mean | max | core-list total incl. outputs |", "|---|---|---|---|---|"]
    for d in DIMS:
        sizes = [len(e["inputs"][d]) for e in ex]
        core = sum(len(x["input"]) + len(json.dumps(x["output"])) for x in fewshot.select(doc, d))
        out.append(f"| {d} | {min(sizes):,} | {sum(sizes) // len(sizes):,} | {max(sizes):,} | {core:,} |")
    unknown = [f"{e['cve']} {t}" for e in ex for t in e["unknown_tags"]]
    out += ["", "## Bracketed tags not recognised", "", *([f"- {u}" for u in unknown] or ["- none"])]
    masked = collections.Counter()
    for e in ex:
        for d in DIMS:
            for cid, n in guard.mask(e["inputs"][d])[1].items():
                masked[(e["cve"], d, cid)] += n
    out += ["", "## Eval CVE IDs in example inputs (masked by the leak guard at call time)", "",
            *([f"- {c} {d}: {cid} x{n}" for (c, d, cid), n in sorted(masked.items())] or ["- none"])]
    strict = "\n".join(json.dumps(x["output"]) for d in DIMS for x in fewshot.select(doc, d, "all"))
    v = guard.violations(strict)
    notes = [f"{x['cve']} {d}" for d in DIMS for x in fewshot.select(doc, d, "all")
             if "quote" in x["output"] and fewshot.is_note(x["output"]["quote"])]
    out += ["", "## Checks on the example outputs", "",
            "- Leak guard (strict): " + ("PASS, no eval CVE ID and no forbidden sheet text" if not v else f"FAIL {v}"),
            "- Shown quotes citing an Exploit tag, CPE string or rater note: " + (", ".join(notes) or "none")]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--snapshot", default=None)
    a = ap.parse_args(argv)
    cfg = load_config()
    out_path = cfg.path(OUT)
    if a.check:
        doc = fewshot.load(out_path)
        print(f"{OUT}: hash OK ({doc['sha256']}), {len(doc['examples'])} examples")
        return 0
    sheet = cfg.path(cfg.inputs.reference_sheet)
    refs = load_reference(sheet, cfg.inputs.tuning_count, cfg.inputs.eval_count)
    rubric = load_rubric(cfg.path(cfg.rubric.path), cfg.rubric.version)
    guard = LeakGuard.from_sources(sheet, rubric.text, cfg.inputs.tuning_count, cfg.inputs.eval_count)
    res = Researcher(cfg, a.snapshot)
    tuning = tuning_set(refs)
    evidence = {c.cve: res.research(c.cve) for c in tuning}
    doc, fix_rows, reason_missing = fewshot.build(
        tuning, evidence, rubric.version, rubric.sha256, hashlib.sha256(sheet.read_bytes()).hexdigest(),
        fewshot.load_fixes(cfg.path(FIXES)), cfg.prompt.fewshot_required)
    fewshot.validate_letters(doc)
    fewshot.save(doc, out_path)
    fewshot.load(out_path)
    fewshot.save_fixes(fix_rows, cfg.path(FIXES))
    with cfg.path(REASONS).open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["cve", "dim", "passage"], quoting=csv.QUOTE_ALL)
        w.writeheader()
        w.writerows(reason_missing)
    run_dir = ROOT / "output" / new_run_id("fewshot")
    run_dir.mkdir(parents=True, exist_ok=True)
    text = report(doc, fix_rows, reason_missing, guard)
    (run_dir / "fewshot_report.md").write_text(text, encoding="utf-8")
    print(text)
    print(f"report: {run_dir / 'fewshot_report.md'}; network calls: {res.network_calls}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
