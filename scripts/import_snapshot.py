#!/usr/bin/env python
"""Load a shared evidence snapshot and verify it.

    python scripts/import_snapshot.py snapshot_S20261111.tar.gz          # checksum from the .sha256 file next to it
    python scripts/import_snapshot.py snapshot_S20261111.tar.gz --sha256 <hex>

Checks the archive's SHA-256, extracts it into cache/, re-checks every file and the snapshot digest,
and marks the snapshot as imported. Runs on an imported snapshot are offline by default: they score
only this evidence and never fetch the web.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore import snapshot  # noqa: E402
from hscore.config import ROOT, load_config  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("archive")
    ap.add_argument("--sha256", default=None)
    a = ap.parse_args(argv)
    cfg = load_config()
    try:
        man = snapshot.import_archive(Path(a.archive), ROOT / "cache", a.sha256)
    except snapshot.SnapshotError as e:
        print(f"import failed: {e}")
        return 1
    if man.get("already_present"):
        print(f"snapshot {man['snapshot_id']} is already in cache/ with the same digest ({man['digest']}); nothing written")
        return 0
    print(f"imported snapshot {man['snapshot_id']}: {man['files']} files, {man['evidence_objects']} Evidence objects")
    print(f"archive checksum OK ({man['archive_sha256']}); digest {man['digest']}")
    if man["snapshot_id"] != cfg.snapshot.pinned:
        print(f"NOTE: config.yaml pins snapshot {cfg.snapshot.pinned}, not {man['snapshot_id']}")
    elif cfg.snapshot.sha256 and cfg.snapshot.sha256 != man["digest"]:
        print("WARNING: config.yaml pins a different digest; runs will refuse to start")
    elif not cfg.snapshot.sha256:
        print("NOTE: config.yaml pins no snapshot digest yet; offline runs need it (pull the latest config.yaml)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
