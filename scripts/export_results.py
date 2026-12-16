#!/usr/bin/env python
"""Write results.xlsx (one row per CVE) from a run's results.jsonl or from the results store.

    python scripts/export_results.py output/<run_id>                 # -> output/<run_id>/results.xlsx
    python scripts/export_results.py --state-dir state --model gpt-luna --out results.xlsx
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore.export import write_xlsx  # noqa: E402
from hscore.schema import Record  # noqa: E402
from hscore.store import Store  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run_dir", nargs="?")
    ap.add_argument("--state-dir", default=None)
    ap.add_argument("--model", default=None)
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    if a.run_dir:
        recs: dict[str, Record] = {}
        for line in (Path(a.run_dir) / "results.jsonl").read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = Record.model_validate_json(line)
                recs[r.cve] = r  # a resumed run may list a CVE twice; the last line wins
        records, out = list(recs.values()), Path(a.out) if a.out else Path(a.run_dir) / "results.xlsx"
    else:
        records = list(Store(a.state_dir).iter_records(a.model))
        out = Path(a.out or "results.xlsx")
    n = write_xlsx(records, out)
    print(f"{n} rows -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
