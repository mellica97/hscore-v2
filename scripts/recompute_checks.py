#!/usr/bin/env python
"""Re-run checks C1-C10 on stored records and settle them again (label status, review reasons,
score). No model call is made; letters, quotes and reasons are not changed. Use it after a change
to the checks.

    python scripts/recompute_checks.py --state-dir state/tuning
    python scripts/recompute_checks.py --state-dir state/tuning --dry-run
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore import review, rules  # noqa: E402
from hscore.config import load_config  # noqa: E402
from hscore.researcher import Researcher  # noqa: E402
from hscore.schema import DIMS  # noqa: E402
from hscore.store import Store  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--state-dir", default=None)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    cfg = load_config()
    store = Store(a.state_dir)
    overrides = review.load_overrides(store.dir / "overrides.jsonl")
    researchers: dict[str, Researcher] = {}
    changed = 0
    for rec in store.iter_records():
        if rec.status in ("failed", "rejected"):
            continue
        ev = researchers.setdefault(rec.snapshot_id, Researcher(cfg, rec.snapshot_id)).load_evidence(rec.cve)
        before = (sorted((f["check"], f["dim"]) for f in rec.check_failures), rec.status, rec.hscore)
        rec.check_failures = rules.run_checks({d: getattr(rec, d).model_dump() for d in DIMS if getattr(rec, d).letter},
                                              ev, rec.reference_table, cfg)
        rec = review.finalize(rec, cfg, overrides)
        after = (sorted((f["check"], f["dim"]) for f in rec.check_failures), rec.status, rec.hscore)
        if after != before:
            changed += 1
            print(f"{rec.model} {rec.cve}: checks {before[0]} -> {after[0]}; status {before[1]} -> {after[1]}; "
                  f"H-SCORE {before[2]} -> {after[2]}")
            if not a.dry_run:
                store.save(rec, event="recompute-checks")
    print(f"{changed} record(s) {'would change' if a.dry_run else 'changed'}; no model calls made.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
