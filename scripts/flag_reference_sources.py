#!/usr/bin/env python
"""Flag reference cells whose label relies on a source that is not among the NVD references.

Writes state/validation/reference_source_flags.csv for the later validation step. Reads the
reference sheet's allowed columns (Reason, Supporting quote) and the cached NVD records only;
no model call, and the sheet is not changed.
"""
from __future__ import annotations

import collections
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore.config import ROOT, load_config  # noqa: E402
from hscore.reference_sheet import load_reference  # noqa: E402
from hscore.researcher import Researcher  # noqa: E402
from hscore.validation_hooks import load_nvd_records, reference_source_flags, save_flags  # noqa: E402

OUT = ROOT / "state" / "validation" / "reference_source_flags.csv"


def main() -> int:
    cfg = load_config()
    refs = load_reference(cfg.path(cfg.inputs.reference_sheet), cfg.inputs.tuning_count, cfg.inputs.eval_count)
    snap = Researcher(cfg).cache.snap
    nvd = load_nvd_records(snap, [r.cve for r in refs])
    missing = [c for c, rec in nvd.items() if rec is None]
    if missing:
        print(f"no cached NVD record for {len(missing)} CVEs: {missing[:5]}")
    rows = reference_source_flags(refs, nvd, cfg.validation.named_sources)
    save_flags(rows, OUT)
    count = collections.Counter((r["set"], r["flag"]) for r in rows)
    print(f"{len(rows)} reference cells -> {OUT.relative_to(ROOT)}")
    for s in ("tuning", "eval"):
        print(f"  {s}: " + ", ".join(f"{f}: {count[(s, f)]}" for f in ("non-nvd-source", "needs-check", "none")))
    by_dim = collections.Counter(r["dim"] for r in rows if r["flag"] != "none")
    print("  flagged cells by dimension: " + ", ".join(f"{d}: {n}" for d, n in sorted(by_dim.items())))
    print("tuning cells flagged:")
    for r in rows:
        if r["set"] == "tuning" and r["flag"] != "none":
            print(f"  {r['cve']} {r['dim']} ({r['letter']}): {r['flag']}: {r['note']}"
                  + (f" [unmatched: {r['unmatched']}]" if r["unmatched"] else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
