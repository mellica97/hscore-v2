#!/usr/bin/env python
"""Phase 1 gateway check.

1. Saves each endpoint's model list to output/<run_id>/available_models.json
   and fails if a configured model is missing.
2. Gets one short live JSON reply from every model in `runs`.
3. Confirms no secret value appears in anything the run wrote.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pydantic import BaseModel  # noqa: E402

from hscore.config import ROOT, load_config, secret_values  # noqa: E402
from hscore.cost import summarise_calls  # noqa: E402
from hscore.leak_guard import LeakGuard  # noqa: E402
from hscore.llm import LLMClient, check_models, new_run_id  # noqa: E402
from hscore.rubric import load_rubric  # noqa: E402


class Ping(BaseModel):
    ok: bool
    word: str


MESSAGES = [
    {"role": "system", "content": "You reply with a single JSON object and nothing else."},
    {"role": "user", "content": 'Reply with this JSON object exactly: {"ok": true, "word": "ready"}'},
]


def files_containing_secret(directory: Path) -> list[str]:
    secrets = secret_values()
    hits = []
    for p in directory.rglob("*"):
        if p.is_file():
            data = p.read_bytes()
            if any(s.encode() in data for s in secrets):
                hits.append(str(p))
    return hits


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--models", nargs="*", help="model keys (default: runs in config.yaml)")
    a = ap.parse_args(argv)
    cfg = load_config()
    keys = a.models or cfg.runs
    run_id = new_run_id("gateway-check")
    run_dir = ROOT / "output" / run_id
    rubric = load_rubric(cfg.path(cfg.rubric.path), cfg.rubric.version)
    guard = LeakGuard.from_sources(cfg.path(cfg.inputs.reference_sheet), rubric.text,
                                   cfg.inputs.tuning_count, cfg.inputs.eval_count)

    lists = check_models(cfg, keys, run_dir)
    for ep, info in lists.items():
        print(f"endpoint {ep}: {len(info['models'])} models listed -> {run_dir / 'available_models.json'}")

    failed = False
    for key in keys:
        client = LLMClient(cfg, key, run_id, run_dir, guard)
        try:
            reply, meta = client.call_with_meta("gateway_check", MESSAGES, Ping)
            print(f"  {key} ({meta.model}): reply={reply} temperature_used={meta.temperature_used} "
                  f"tokens in/out={meta.input_tokens}/{meta.output_tokens} "
                  f"http_attempts={meta.http_attempts} repaired={meta.repaired}")
        except Exception as e:
            failed = True
            print(f"  {key}: FAILED: {type(e).__name__}: {e}")

    total = summarise_calls(cfg, run_dir / "calls.jsonl")["total"]
    print(f"calls logged: {total['calls']}, tokens in/out: {total['input_tokens']}/{total['output_tokens']}, "
          f"cost: ${total['cost_usd']:.4f}")
    leaks = files_containing_secret(run_dir)
    print("secret scan of run output:", "CLEAN" if not leaks else f"SECRET FOUND IN {leaks}")
    return 1 if (failed or leaks) else 0


if __name__ == "__main__":
    raise SystemExit(main())
