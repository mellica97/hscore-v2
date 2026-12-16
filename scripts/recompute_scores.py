#!/usr/bin/env python
"""Re-apply the weights and level values in a config file to the stored letters.

No model call is made. Only `hscore` and `vector` change; letters, tags, label
status and reviewer overrides are left exactly as stored.

    python scripts/recompute_scores.py                     # use config.yaml
    python scripts/recompute_scores.py --config alt.yaml   # try other weights/levels
    python scripts/recompute_scores.py --dry-run
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore.config import load_config  # noqa: E402
from hscore.score import apply_score  # noqa: E402
from hscore.store import Store  # noqa: E402


def recompute(cfg, store: Store, model: str | None = None, dry_run: bool = False) -> list[dict]:
    changes = []
    for rec in store.iter_records(model):
        old = (rec.hscore, rec.vector)
        apply_score(rec, cfg)
        if (rec.hscore, rec.vector) != old:
            changes.append({"cve": rec.cve, "model": rec.model, "old": old[0], "new": rec.hscore, "vector": rec.vector})
            if not dry_run:
                store.save(rec, event="recompute", note=f"weights={cfg.weights} levels={cfg.levels}")
    return changes


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None, help="config file with the weights/levels to apply")
    ap.add_argument("--state-dir", default=None)
    ap.add_argument("--model", default=None, help="only this model's results")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    changes = recompute(cfg, Store(a.state_dir), a.model, a.dry_run)
    for c in changes:
        print(f"{c['model']}  {c['cve']}  {c['old']} -> {c['new']}  {c['vector']}")
    print(f"{len(changes)} record(s) {'would change' if a.dry_run else 'changed'}; no model calls made.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
