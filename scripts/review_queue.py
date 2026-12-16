#!/usr/bin/env python
"""Human review queue (spec section 8).

    python scripts/review_queue.py export [--state-dir state] [--out review/queue_<date>.xlsx]
    python scripts/review_queue.py import review/queue_<date>.xlsx [--state-dir state]

export  one row per (CVE, dimension, model) to review: reason code, current letter / quote / reason,
        check failures, critic findings, arbitration and the evidence passages with links. The
        reviewer fills in decision_letter (decision_tag for MS), decision_reason and reviewer.
import  validates the file, appends to <state-dir>/overrides.jsonl, and recomputes the affected
        records' scores, label status and vectors. Overrides are final: no later run or refresh
        overwrites them.
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore import review  # noqa: E402
from hscore.config import ROOT, load_config  # noqa: E402
from hscore.researcher import Researcher  # noqa: E402
from hscore.store import Store  # noqa: E402


def evidence_for(cfg, records) -> dict:
    researchers: dict[str, Researcher] = {}
    out = {}
    for r in records:
        res = researchers.setdefault(r.snapshot_id, Researcher(cfg, r.snapshot_id))
        ev = res.load_evidence(r.cve)
        if ev is not None:
            out[r.cve] = ev
    return out


def do_export(cfg, store: Store, out: Path) -> int:
    records = [r for r in store.iter_records() if r.status == "review"]
    n = review.export_queue(records, evidence_for(cfg, records), out)
    print(f"{n} row(s) from {len(records)} record(s) to review -> {out}")
    return n


def do_import(cfg, store: Store, path: Path) -> list[tuple]:
    known = {(r.cve, r.model): r for r in store.iter_records()}
    entries = review.read_decisions(path, known)
    if not entries:
        print("no decisions filled in; nothing imported")
        return []
    ov_path = store.dir / "overrides.jsonl"
    review.append_overrides(entries, ov_path)
    overrides = review.load_overrides(ov_path)
    changed = []
    for e in entries:
        for (cve, model), rec in known.items():
            if cve != e["cve"] or (e["model"] != "all" and model != e["model"]):
                continue
            before = (getattr(rec, e["dimension"]).letter, rec.hscore, rec.vector, rec.status)
            # a new decision answers a re-queue by the refresh (reason evidence-changed) for this cell
            rec.review_reasons = [x for x in rec.review_reasons if x != f"{e['dimension']}:evidence-changed"]
            rec = review.finalize(rec, cfg, overrides)
            store.save(rec, event="override", note=f"{e['dimension']} -> {e['letter']} by {e['reviewer']}")
            known[(cve, model)] = rec
            after = (getattr(rec, e["dimension"]).letter, rec.hscore, rec.vector, rec.status)
            changed.append((cve, model, e["dimension"], before, after))
            print(f"{cve} {model} {e['dimension']}: {before[0]} -> {after[0]}; H-SCORE {before[1]} -> {after[1]}; "
                  f"{before[2]} -> {after[2]}; status {before[3]} -> {after[3]}")
    print(f"{len(entries)} decision(s) appended to {ov_path}")
    return changed


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    ex = sub.add_parser("export")
    ex.add_argument("--state-dir", default=None)
    ex.add_argument("--out", default=None)
    im = sub.add_parser("import")
    im.add_argument("file")
    im.add_argument("--state-dir", default=None)
    a = ap.parse_args(argv)
    cfg = load_config()
    store = Store(a.state_dir)
    if a.cmd == "export":
        date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        do_export(cfg, store, Path(a.out) if a.out else ROOT / "review" / f"queue_{date}.xlsx")
    else:
        try:
            do_import(cfg, store, Path(a.file))
        except review.ReviewError as e:
            print(str(e))
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
