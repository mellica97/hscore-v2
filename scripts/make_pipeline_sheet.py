#!/usr/bin/env python
"""Make the pipeline copy of the reference sheet for collaborators.

    python scripts/make_pipeline_sheet.py --out /path/to/shared/data/reference/reference_scoring_sheet_scored.xlsx

Tuning rows stay as they are. Eval rows keep the CVE ID, Set and the input / evidence columns; their
Decision, Supporting quote, Reason, H-SCORE and Label status are blanked. The history, Note,
Rubric-defect flag and Rubric ambiguous? columns and the Rubric v0.4 tab are removed. The full sheet
is never overwritten.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore.config import load_config  # noqa: E402
from hscore.reference_sheet import eval_ids, load_reference, tuning_set  # noqa: E402
from hscore.reference_sheet import make_pipeline_copy  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    cfg = load_config()
    src, dst = cfg.path(cfg.inputs.reference_sheet), Path(a.out)
    if dst.resolve() == src.resolve():
        print("refusing: --out is the full sheet itself")
        return 1
    info = make_pipeline_copy(src, dst)
    full, copy = load_reference(src), load_reference(dst)
    same_tuning = [(c.cve, c.labels, c.inputs) for c in tuning_set(full)] == [(c.cve, c.labels, c.inputs) for c in tuning_set(copy)]
    print(f"pipeline copy: {dst}")
    print(f"  eval CVEs redacted: {sum(c.redacted for c in copy)} of {info['eval_cves']} ({info['cells_blanked']} cells blanked)")
    print(f"  columns removed: {info['columns_removed']}; tabs removed: {info['tabs_removed']}")
    print(f"  tuning rows identical to the full sheet: {same_tuning}; eval IDs identical: {eval_ids(full) == eval_ids(copy)}")
    print(f"  sha256 {hashlib.sha256(dst.read_bytes()).hexdigest()}")
    return 0 if same_tuning else 1


if __name__ == "__main__":
    raise SystemExit(main())
