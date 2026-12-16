#!/usr/bin/env python
"""Combine several runs (e.g. Luna, Qwen, Llama) into one comparison table for Phase 7.

    python scripts/merge_runs.py output/<run_a> output/<run_b> [output/<run_c> ...] [--out output/merged_x]

Each run directory needs manifest.json and results.jsonl (what scripts/package_run.py packs). The runs
must share the rubric, few-shot and snapshot hashes, unless --allow-different-inputs is given.
Writes comparison.csv (one row per CVE: every run's final and scorer-only letters, H-SCORE, status),
agreement.csv (per pair of runs: identical letters per dimension, identical H-SCORE, Spearman rho,
invalid labels) and comparison.md.
"""
from __future__ import annotations

import argparse
import csv
import itertools
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from scipy.stats import spearmanr  # noqa: E402

from hscore.config import ROOT  # noqa: E402
from hscore.llm import new_run_id  # noqa: E402
from hscore.schema import DIMS, Record  # noqa: E402

HASHES = ("rubric_sha256", "fewshot_sha256", "snapshot_sha256")


def load_run(d: Path) -> tuple[dict, dict[str, Record]]:
    man = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
    recs = {}
    for line in (d / "results.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            r = Record.model_validate_json(line)
            recs[r.cve] = r  # a later line for the same CVE (a resumed run) wins
    return man, recs


def label(man: dict, taken: set) -> str:
    base = man.get("model_key") or man.get("model") or man["run_id"]
    name, i = base, 2
    while name in taken:
        name, i = f"{base}#{i}", i + 1
    taken.add(name)
    return name


def agreement(a: dict[str, Record], b: dict[str, Record], which: str) -> dict:
    common = sorted(c for c in set(a) & set(b) if a[c].status != "rejected" and b[c].status != "rejected")
    row = {"cves_in_both": len(common)}
    for d in DIMS:
        pairs = [((getattr(a[c], d).letter if which == "final" else a[c].scorer_letters.get(d, "")),
                  (getattr(b[c], d).letter if which == "final" else b[c].scorer_letters.get(d, ""))) for c in common]
        pairs = [p for p in pairs if p[0] and p[1]]
        row[f"{d}_identical"] = round(sum(x == y for x, y in pairs) / len(pairs), 3) if pairs else None
    scored = [(a[c].hscore, b[c].hscore) for c in common if a[c].hscore is not None and b[c].hscore is not None]
    row["hscore_identical"] = round(sum(x == y for x, y in scored) / len(scored), 3) if scored else None
    row["hscore_spearman_rho"] = round(float(spearmanr([x for x, _ in scored], [y for _, y in scored]).statistic), 3) \
        if len(scored) > 2 else None
    return row


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--out", default=None)
    ap.add_argument("--allow-different-inputs", action="store_true")
    a = ap.parse_args(argv)
    runs, taken = [], set()
    for d in a.runs:
        man, recs = load_run(Path(d))
        runs.append((label(man, taken), man, recs))
    diffs = [f"{h}: " + ", ".join(f"{n}={(m.get(h) or '-')[:12]}" for n, m, _ in runs)
             for h in HASHES if len({m.get(h) for _, m, _ in runs}) > 1]
    if diffs and not a.allow_different_inputs:
        print("refusing to merge: the runs used different inputs:\n  - " + "\n  - ".join(diffs))
        return 2
    out = Path(a.out) if a.out else ROOT / "output" / f"merged_{new_run_id()}"
    out.mkdir(parents=True, exist_ok=True)
    cves = sorted(set().union(*(r.keys() for _, _, r in runs)))
    header = ["cve", "is_reference_cve"]
    for n, _, _ in runs:
        header += [f"{n}:{d}" for d in DIMS] + [f"{n}:H-SCORE", f"{n}:vector", f"{n}:status"] \
            + [f"{n}:scorer_only:{d}" for d in DIMS] + [f"{n}:review_reasons"]
    with (out / "comparison.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        for c in cves:
            row = [c, any(r.get(c) and r[c].is_reference_cve for _, _, r in runs)]
            for _, _, recs in runs:
                r = recs.get(c)
                if r is None:
                    row += [""] * (len(DIMS) * 2 + 4)
                    continue
                row += [getattr(r, d).letter for d in DIMS] + [r.hscore, r.vector, r.status] \
                    + [r.scorer_letters.get(d, "") for d in DIMS] + ["; ".join(r.review_reasons)]
            w.writerow(row)
    pair_rows = []
    for (na, ma, ra), (nb, mb, rb) in itertools.combinations(runs, 2):
        for which in ("final", "scorer-only"):
            pair_rows.append({"run_a": na, "run_b": nb, "letters": which, **agreement(ra, rb, which)})
    with (out / "agreement.csv").open("w", newline="", encoding="utf-8") as f:
        if pair_rows:
            w = csv.DictWriter(f, fieldnames=list(pair_rows[0]))
            w.writeheader()
            w.writerows(pair_rows)
    lines = ["# Run comparison", "", "| run | model | critic mode | temperature | CVEs | ok | review | failed | invalid labels |",
             "|---|---|---|---|---|---|---|---|---|"]
    for n, m, recs in runs:
        st = [r.status for r in recs.values()]
        inv = sum(1 for r in recs.values() for x in r.review_reasons if x.endswith(":invalid-label"))
        lines.append(f"| {n} | {m.get('model')} | {m.get('critic_mode')} | {(m.get('temperature') or {}).get('used')} | "
                     f"{len(recs)} | {st.count('ok')} | {st.count('review')} | {st.count('failed')} | {inv} |")
    lines += ["", "Inputs: " + ("identical" if not diffs else "DIFFERENT: " + "; ".join(diffs)), "",
              "| run A | run B | letters | " + " | ".join(DIMS) + " | identical H-SCORE | Spearman rho |",
              "|---|---|---|" + "---|" * len(DIMS) + "---|---|"]
    for p in pair_rows:
        lines.append(f"| {p['run_a']} | {p['run_b']} | {p['letters']} | "
                     + " | ".join(str(p[f'{d}_identical']) for d in DIMS)
                     + f" | {p['hscore_identical']} | {p['hscore_spearman_rho']} |")
    (out / "comparison.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\nwritten: {out}/comparison.csv, agreement.csv, comparison.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
