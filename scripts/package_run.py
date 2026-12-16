#!/usr/bin/env python
"""Pack the shareable part of one run, to send back for merging.

    python scripts/package_run.py output/<run_id>        # -> exports/run_<run_id>.zip

Included: manifest.json, results.jsonl, available_models.json, local_model.json and the run's
*_report.md. Left out on purpose: calls.jsonl (raw model responses), leak_guard.jsonl, keys, .env,
the review queue and the state/ store.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore.config import ROOT, secret_values  # noqa: E402

INCLUDE = ("manifest.json", "results.jsonl", "available_models.json", "local_model.json")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run_dir")
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    d = Path(a.run_dir)
    files = [d / n for n in INCLUDE if (d / n).exists()] + sorted(d.glob("*_report.md"))
    if not (d / "manifest.json").exists() or not (d / "results.jsonl").exists():
        print(f"{d} has no manifest.json or results.jsonl")
        return 1
    secrets = secret_values()
    for f in files:
        data = f.read_bytes()
        if any(s.encode() in data for s in secrets):
            print(f"refusing: {f.name} contains a secret value")
            return 1
    out = Path(a.out) if a.out else ROOT / "exports" / f"run_{d.name}.zip"
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for f in files:
            z.write(f, arcname=f"{d.name}/{f.name}")
    print(f"{out} ({', '.join(f.name for f in files)}); sha256 {hashlib.sha256(out.read_bytes()).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
