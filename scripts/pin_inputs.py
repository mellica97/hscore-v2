#!/usr/bin/env python
"""Pin the current input hashes in config.yaml (pinned_inputs and snapshot.sha256).

    python scripts/pin_inputs.py               # rubric and few-shot file
    python scripts/pin_inputs.py --snapshot    # also the digest of the pinned snapshot (after the evidence run)
    python scripts/pin_inputs.py --show        # print the current and pinned hashes, change nothing

Every run refuses to start when its inputs differ from these pins (unless --allow-different-inputs).
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore import fewshot, snapshot  # noqa: E402
from hscore.config import ROOT, load_config  # noqa: E402
from hscore.rubric import load_rubric  # noqa: E402


def set_value(text: str, block: str, key: str, value: str) -> str:
    """Replace `key: ...` inside the top-level `block:` of config.yaml, keeping the comments."""
    pat = re.compile(rf"(^{block}:\n(?:[ \t].*\n|\n)*?[ \t]+{key}:[ \t]*)(\"[^\"]*\"|[0-9a-f]*)", re.M)
    new, n = pat.subn(lambda m: m.group(1) + f'"{value}"', text, count=1)
    if n != 1:
        raise SystemExit(f"could not find {block}.{key} in config.yaml")
    return new


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--snapshot", action="store_true")
    ap.add_argument("--show", action="store_true")
    a = ap.parse_args(argv)
    cfg = load_config()
    rubric = load_rubric(cfg.path(cfg.rubric.path), cfg.rubric.version)
    doc = fewshot.load(cfg.path("data/fewshot/examples_v2.json"))
    if a.snapshot and not snapshot.seal_reason(ROOT / "cache", cfg.snapshot.pinned):
        snapshot.seal(ROOT / "cache", cfg.snapshot.pinned)  # a snapshot still being built is finished first
        print(f"sealed snapshot {cfg.snapshot.pinned}: it is read-only from now on")
    snap = snapshot.digest(ROOT / "cache", cfg.snapshot.pinned) if (a.snapshot or a.show) else None
    print(f"rubric   {rubric.sha256}  (pinned: {cfg.pinned_inputs.rubric_sha256 or '-'})")
    print(f"few-shot {doc['sha256']}  (pinned: {cfg.pinned_inputs.fewshot_sha256 or '-'})")
    if snap:
        print(f"snapshot {cfg.snapshot.pinned} {snap}  (pinned: {cfg.snapshot.sha256 or '-'})")
    if a.show:
        return 0
    path = ROOT / "config.yaml"
    text = path.read_text(encoding="utf-8")
    text = set_value(text, "pinned_inputs", "rubric_sha256", rubric.sha256)
    text = set_value(text, "pinned_inputs", "fewshot_sha256", doc["sha256"])
    if a.snapshot:
        text = set_value(text, "snapshot", "sha256", snap)
    path.write_text(text, encoding="utf-8")
    load_config()  # still valid
    print("pinned in config.yaml" + (" (with the snapshot digest)" if a.snapshot else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
