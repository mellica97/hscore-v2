#!/usr/bin/env python
"""Dynamic refresh (build spec section 9): KEV, NVD and GitHub again; only ES and MS re-scored; a new snapshot.

    python scripts/refresh.py --dry-run              # what would change: no model call, nothing written
    python scripts/refresh.py                        # refresh state/ against its snapshot (GitHub when it is due)
    python scripts/refresh.py --github yes           # force the weekly GitHub proof-of-concept re-check

What a refresh does (details in src/hscore/refresh.py):
  - KEV: a corpus CVE that is newly listed moves to ES Active, reason "KEV listed <date>" (code, no model call).
  - NVD: records modified since the last refresh (lastModStartDate/lastModEndDate, 120-day windows, paged,
    rate-limited). Each changed CVE: Researcher again, Reference reader, ES and MS scorers with the stored HL
    root_unpatchable, checks C1-C10, score. Newly rejected CVEs become rejected.
  - GitHub (every refresh.github_every_days days): new repositories for CVEs below ES Weaponized; the Reference
    reader classifies each one before it can change ES.
  - PAD, HL and AS are never re-scored. Reviewer overrides are never overwritten; an overridden cell with new
    evidence goes back to the review queue with reason evidence-changed.
  - Every change is appended to <state-dir>/refresh_log.jsonl; the state's snapshot becomes a new, sealed
    snapshot (S<date>, S<date>-2, ...). Earlier snapshots, such as the pinned S20261111, are never written.
  - Only the models under refresh.models in config.yaml are refreshed (default: the primary model).
  - The run stops before any model call if the estimated cost exceeds refresh.max_cost_usd (--max-cost-usd).

Options for tests on copies (refused for state/ and cache/):
  --state-dir state_refresh_test --cache-dir cache_refresh_test
  --simulate-kev CVE-YYYY-NNNN[:YYYY-MM-DD]      add a simulated KEV entry to the downloaded catalogue
  --simulate-nvd-change CVE-YYYY-NNNN=FILE.json  treat FILE (an NVD 'cve' object) as that CVE's modified record

Scheduling (this script installs nothing; add the line yourself):
  cron (Linux/macOS, `crontab -e`), every day at 03:15 local time:
    15 3 * * * cd "/path/to/H-score version 4" && .venv/bin/python scripts/refresh.py >> output/refresh_cron.log 2>&1
  Windows Task Scheduler (one command in cmd.exe):
    schtasks /Create /SC DAILY /ST 03:15 /TN hscore-refresh /TR "cmd /c cd /d C:\\path\\to\\repo && .venv\\Scripts\\python.exe scripts\\refresh.py >> output\\refresh_cron.log 2>&1"
  Daily is fine: NVD and KEV are checked each time, GitHub only every refresh.github_every_days days.

Exit codes: 0 done, 1 error, 2 refused (configuration, simulation on real data), 3 stopped at the cost limit.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore import refresh  # noqa: E402
from hscore.config import ROOT, ConfigError, load_config  # noqa: E402
from hscore.snapshot import SnapshotError  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="list what would change; no model call, nothing written")
    ap.add_argument("--state-dir", default=str(ROOT / "state"))
    ap.add_argument("--cache-dir", default=str(ROOT / "cache"))
    ap.add_argument("--models", nargs="*", help="a subset of refresh.models in config.yaml")
    ap.add_argument("--github", choices=("auto", "yes", "no"), default="auto",
                    help="auto: when refresh.github_every_days have passed since the last check")
    ap.add_argument("--cves", nargs="*", help="act only on these CVEs (the check times are then not moved on)")
    ap.add_argument("--max-cost-usd", type=float, default=None, help="default: refresh.max_cost_usd in config.yaml")
    ap.add_argument("--simulate-kev", action="append", default=[], metavar="CVE[:DATE]")
    ap.add_argument("--simulate-nvd-change", action="append", default=[], metavar="CVE=FILE")
    ap.add_argument("--summary-json", default=None, help="also write the plan / result as JSON to this file")
    a = ap.parse_args(argv)
    cfg = load_config()
    try:
        out = refresh.run(cfg, state_dir=Path(a.state_dir), cache_root=Path(a.cache_dir), models=a.models,
                          dry_run=a.dry_run, github=a.github, cves=a.cves, simulate_kev=tuple(a.simulate_kev),
                          simulate_nvd=tuple(a.simulate_nvd_change), max_cost_usd=a.max_cost_usd,
                          log=lambda s: print(s, flush=True))
    except refresh.CostLimit as e:
        print(f"STOPPED: {e}")
        return 3
    except (ConfigError, refresh.RefreshError, SnapshotError) as e:
        print(f"refused: {e}")
        return 2
    if a.summary_json:
        Path(a.summary_json).write_text(json.dumps(out, indent=1, default=str), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
