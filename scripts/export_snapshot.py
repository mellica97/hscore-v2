#!/usr/bin/env python
"""Write one evidence snapshot to a single archive with a checksum, for collaborators.

    python scripts/export_snapshot.py                      # the pinned snapshot -> exports/snapshot_<id>.tar.gz
    python scripts/export_snapshot.py --snapshot S20261111 --out /path/snapshot.tar.gz

Writes the archive and <archive>.sha256. The archive holds cache/snapshots/<id>/ (records, page
metadata, Evidence objects) and the page bytes and texts those records point to, plus a manifest
with every file's SHA-256 and the snapshot digest. exports/ is not committed to git.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore import fewshot, snapshot  # noqa: E402
from hscore.config import ROOT, load_config  # noqa: E402
from hscore.rubric import load_rubric  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--snapshot", default=None)
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    cfg = load_config()
    sid = a.snapshot or cfg.snapshot.pinned
    out = Path(a.out) if a.out else ROOT / "exports" / f"snapshot_{sid}.tar.gz"
    rubric = load_rubric(cfg.path(cfg.rubric.path), cfg.rubric.version)
    doc = fewshot.load(cfg.path("data/fewshot/examples_v2.json"))
    man = snapshot.export(ROOT / "cache", sid, out, {"rubric_sha256": rubric.sha256, "fewshot_sha256": doc["sha256"]})
    print(f"snapshot {sid}: {man['files']} files, {man['bytes'] / 1e6:.1f} MB, {man['evidence_objects']} Evidence objects")
    print(f"digest (pin as snapshot.sha256 in config.yaml): {man['digest']}")
    print(f"archive: {out}\nchecksum: {man['archive_sha256']}  (also in {out.name}.sha256)")
    if cfg.snapshot.sha256 and cfg.snapshot.sha256 != man["digest"]:
        print(f"NOTE: config.yaml pins a different digest ({cfg.snapshot.sha256}); run scripts/pin_inputs.py --snapshot")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
