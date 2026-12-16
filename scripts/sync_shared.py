#!/usr/bin/env python
"""Sync the shared GitHub copy (sharing.repo in config.yaml) from this local repository.

    python scripts/sync_shared.py                    # step 1: copy, regenerate the sheet, check, test, show the diff
    python scripts/sync_shared.py --push -m "..."    # step 2, after you have looked: commit and push exactly that

Step 1 copies only git-tracked, allowlisted files of a clean local repository (code, tests, config,
README and dependency files, rubric, few-shot, MITRE and corpus files) into the clone, removes
files deleted locally, and regenerates data/reference/ as the pipeline copy of the reference sheet.
It never copies the full sheet, cache/, state/, output/, review/, exports/ or .env. It refuses if a
file holds a secret value or a few-shot file names an eval CVE, runs the tests in the clone, stages
the change, prints the file list and diff stat, and writes the full diff to exports/. Nothing is
committed or pushed in step 1. Step 2 refuses if the clone changed after step 1.
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore import share  # noqa: E402
from hscore.config import ROOT, load_config, load_env, secret_values  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--clone", default=None, help="path of the shared clone (default: sharing.clone in config.yaml)")
    ap.add_argument("--push", action="store_true", help="step 2: commit and push what step 1 showed")
    ap.add_argument("-m", "--message", default="Sync from the maintainer's repository")
    ap.add_argument("--no-tests", action="store_true")
    a = ap.parse_args(argv)
    cfg = load_config()
    load_env()
    clone = Path(a.clone) if a.clone else (ROOT / cfg.sharing.clone).resolve()
    try:
        if a.push:
            print(share.push(clone, a.message))
            return 0
        if not clone.exists():
            print(f"no clone at {clone}: create it with  gh repo clone {cfg.sharing.repo} {clone}")
            return 1
        out = share.prepare(ROOT, clone, cfg.sharing.repo, cfg.path(cfg.inputs.reference_sheet), secret_values(),
                            None if a.no_tests else share.tests_command(ROOT))
    except share.SyncError as e:
        print(f"sync stopped: {e}")
        return 1
    if not out["changed"]:
        print(f"the shared copy at {clone} already matches local commit {out['local_commit']}; nothing to push")
        return 0
    diff_path = ROOT / "exports" / f"sync_diff_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.patch"
    diff_path.parent.mkdir(parents=True, exist_ok=True)
    diff_path.write_text(out["diff"], encoding="utf-8")
    print(f"shared clone: {clone}  (origin {cfg.sharing.repo}); from local commit {out['local_commit']}")
    print(f"tests in the clone: {out['tests'] or 'not run'}")
    print("\nfiles that will change (A added, M modified, D deleted):")
    print(out["status"].rstrip())
    print("\n" + out["stat"].rstrip())
    print(f"\nfull diff: {diff_path}")
    print(f"the clone will hold {out['files']} files after the commit")
    print('\nnothing is committed or pushed yet. After reviewing, run:\n  python scripts/sync_shared.py --push -m "<message>"')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
