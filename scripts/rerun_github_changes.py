#!/usr/bin/env python
"""Re-run only what a change to the GitHub search rule affects.

For the tuning CVEs: repeat the GitHub search, find the CVEs whose kept-repository
set changed, and for those re-run the Reference reader and the ES and MS scorers.
PAD, HL and AS are carried over from the previous run. Writes a before/after
report plus the full smoke-test report on the merged records.

    python scripts/rerun_github_changes.py                       # previous run = latest tuning run per model
    python scripts/rerun_github_changes.py --runs output/<run_a> output/<run_b>
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_fewshot  # noqa: E402
import run_tuning  # noqa: E402
from hscore import fewshot  # noqa: E402
from hscore.config import ROOT, load_config  # noqa: E402
from hscore.leak_guard import LeakGuard  # noqa: E402
from hscore.llm import LLMClient, check_models, new_run_id  # noqa: E402
from hscore.reference_sheet import load_reference, tuning_set  # noqa: E402
from hscore.researcher import Researcher  # noqa: E402
from hscore.rubric import load_rubric  # noqa: E402
from hscore.runner import Context, score_cve  # noqa: E402
from hscore.schema import DIMS, Record  # noqa: E402


def kept(ev) -> list[str]:
    return [g["full_name"] for g in ev.pointers.github] if ev else []


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", nargs="*", help="previous tuning run directories (one per model)")
    a = ap.parse_args(argv)
    cfg = load_config()
    sheet = cfg.path(cfg.inputs.reference_sheet)
    refs = load_reference(sheet, cfg.inputs.tuning_count, cfg.inputs.eval_count)
    tuning = tuning_set(refs)
    rubric = load_rubric(cfg.path(cfg.rubric.path), cfg.rubric.version)
    guard = LeakGuard.from_sources(sheet, rubric.text, cfg.inputs.tuning_count, cfg.inputs.eval_count)
    runs = [Path(r) for r in (a.runs or [])] or [
        sorted((ROOT / "output").glob(f"*_tuning_{k}"))[-1] for k in cfg.runs]

    # 1. GitHub search again, under the current rule
    res = Researcher(cfg)
    before = {c.cve: res.load_evidence(c.cve) for c in tuning}
    for c in tuning:
        res.cache.delete("github_search", f"{c.cve}.json")  # refused for a sealed snapshot (such as the pinned one)
    after = {c.cve: res.research(c.cve) for c in tuning}
    changed = [c.cve for c in tuning if kept(before[c.cve]) != kept(after[c.cve])]
    out_base = ROOT / "output" / new_run_id("github-rule")
    out_base.mkdir(parents=True, exist_ok=True)
    with (out_base / "github_search_log.jsonl").open("w", encoding="utf-8") as f:
        for c in tuning:
            p = after[c.cve].pointers
            f.write(json.dumps({"cve": c.cve, **p.github_counts, "classified": None,
                                "kept_before": kept(before[c.cve]),
                                "kept": [{"repo": g["full_name"], "stars": g["stars"], "kept_because": g.get("kept_because", "")}
                                         for g in p.github],
                                "dropped": [{"repo": g["full_name"], "stars": g["stars"], "reason": g["reason"]}
                                            for g in p.github_skipped]}) + "\n")
    print(f"GitHub search repeated for {len(tuning)} CVEs; kept-repository set changed for {len(changed)}: {changed}")

    # 2. the examples are rebuilt from the new evidence (their prompt text should not change)
    old_doc = fewshot.load(cfg.path(build_fewshot.OUT))
    doc, fix_rows, reason_missing = fewshot.build(
        tuning, after, rubric.version, rubric.sha256, old_doc["source_sheet_sha256"],
        fewshot.load_fixes(cfg.path(build_fewshot.FIXES)), cfg.prompt.fewshot_required)
    same_text = all(fewshot.select(doc, d, n) == fewshot.select(old_doc, d, n) for d in DIMS for n in ("core", "all"))
    fewshot.save(doc, cfg.path(build_fewshot.OUT))
    fewshot.save_fixes(fix_rows, cfg.path(build_fewshot.FIXES))

    # 3. Reference reader + ES + MS again for the changed CVEs, per model
    for prev_dir in runs:
        prev = [Record.model_validate_json(line) for line in (prev_dir / "results.jsonl").read_text().splitlines() if line.strip()]
        key = prev[0].model
        run_id = new_run_id(f"tuning_{key}_github-rule")
        run_dir = ROOT / "output" / run_id
        check_models(cfg, [key], run_dir)
        client = LLMClient(cfg, key, run_id, run_dir, guard)
        ctx = Context(cfg, rubric, doc, run_id)
        merged, rows = [], []
        for r in prev:
            if r.cve not in changed:
                merged.append(r)
                continue
            new = score_cve(after[r.cve], client, ctx, keep=r, rerun=("ES", "MS"))
            merged.append(new)
            classified = {row["url"].split("github.com/")[-1]: row["category"]
                          for row in new.reference_table if row["origin"] == "github-search"}
            rows.append((r, new, classified))
            print(f"  {key} {r.cve}: ES {r.ES.letter}->{new.ES.letter} MS {r.MS.letter}->{new.MS.letter} "
                  f"H {r.hscore}->{new.hscore} checks={len(new.check_failures)}", flush=True)
        with (run_dir / "results.jsonl").open("w", encoding="utf-8") as f:
            for r in merged:
                f.write(r.model_dump_json() + "\n")
        by = {c.cve: c for c in tuning}
        head = [f"# GitHub rule change: before / after ({key})", "",
                f"- Previous run: `{prev_dir.name}`",
                f"- Kept-repository set changed for {len(changed)} of {len(tuning)} tuning CVEs: {', '.join(changed) or 'none'}",
                "- Re-run for those CVEs only: GitHub search, Reference reader, ES scorer, MS scorer. PAD, HL and AS are carried over.",
                f"- Few-shot examples rebuilt from the new evidence; text shown to the models "
                f"{'unchanged' if same_text else 'CHANGED'} (file sha256 {old_doc['sha256'][:12]}... -> {doc['sha256'][:12]}...)", "",
                "| CVE | repositories before | repositories after (reader's category) | ES before -> after (sheet) | "
                "MS before -> after (sheet) | H-SCORE before -> after (sheet) | C1-C8 before -> after |",
                "|---|---|---|---|---|---|---|"]
        for old, new, classified in rows:
            head.append(
                f"| {old.cve} | {', '.join(kept(before[old.cve])) or 'none'} | "
                f"{'; '.join(f'{k} = {v}' for k, v in classified.items()) or 'none'} | "
                f"{old.ES.letter or '-'} -> {new.ES.letter or '-'} ({by[old.cve].labels['ES'].decision}) | "
                f"{old.MS.letter or '-'} -> {new.MS.letter or '-'} ({by[old.cve].labels['MS'].decision}) | "
                f"{old.hscore} -> {new.hscore} ({by[old.cve].hscore}) | {len(old.check_failures)} -> {len(new.check_failures)} |")
        head += ["", "Dropped repositories and their reasons are in `" + str((out_base / 'github_search_log.jsonl').relative_to(ROOT)) + "`.",
                 "", "The token table below covers only the calls of this partial re-run.", "", "---", ""]
        text = "\n".join(head) + run_tuning.report(cfg, key, merged, tuning, run_dir / "calls.jsonl",
                                                   cfg.inputs.corpus_count - 1, doc, after, rubric)
        (run_dir / "tuning_report.md").write_text(text, encoding="utf-8")
        print(f"report: {run_dir / 'tuning_report.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
