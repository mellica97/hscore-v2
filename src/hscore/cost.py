"""Token counts -> US$ using the price table in config.yaml. Local models cost 0."""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from .config import Config

# Public list prices (US$ per million tokens), used to PROJECT and cap cost (pilot reports, the refresh cost
# limit); the prices in config.yaml stay as the user sets them. Luna: OpenAI's rates after the July 2026 cut.
LIST_PRICES = {"ai2s-external-gpt-5.6-luna": {"input": 0.20, "cached_input": 0.02, "output": 1.20},
               "ai2s-external-claude-haiku-4-5": {"input": 1.00, "cached_input": 0.10, "output": 5.00}}


def list_cost(model_name: str, input_tokens: int, cached_input_tokens: int, output_tokens: int) -> float:
    """US$ at LIST_PRICES (0 for a model without a list price, such as a local one)."""
    p = LIST_PRICES.get(model_name)
    if p is None:
        return 0.0
    return ((input_tokens - cached_input_tokens) * p["input"] + cached_input_tokens * p["cached_input"]
            + output_tokens * p["output"]) / 1e6


def call_cost(cfg: Config, model_key: str, input_tokens: int, output_tokens: int,
              cached_input_tokens: int = 0, cache_write_tokens: int = 0) -> float:
    """`input_tokens` is the total prompt size; the cached and cache-write parts of it are priced separately."""
    m = cfg.models[model_key]
    if m.endpoint == "local":
        return 0.0
    price = cfg.prices_usd_per_million_tokens.get(m.name)
    if price is None:
        raise KeyError(f"no price for model {m.name!r} in config.yaml (prices_usd_per_million_tokens)")
    cached_price = price.input if price.cached_input is None else price.cached_input
    write_price = price.input if price.cache_write is None else price.cache_write
    plain = max(0, input_tokens - cached_input_tokens - cache_write_tokens)
    return (plain * price.input + cached_input_tokens * cached_price + cache_write_tokens * write_price
            + output_tokens * price.output) / 1_000_000


def summarise_calls(cfg: Config, calls_path: str | Path) -> dict:
    """Tokens and cost per CVE and in total, from a run's calls.jsonl."""
    zero = lambda: {"calls": 0, "input_tokens": 0, "cached_input_tokens": 0, "cache_write_tokens": 0,  # noqa: E731
                    "output_tokens": 0, "cost_usd": 0.0}
    per_cve: dict[str, dict] = defaultdict(zero)
    per_agent: dict[str, dict] = defaultdict(zero)
    total = zero()
    p = Path(calls_path)
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            c = json.loads(line)
            i, o = c.get("input_tokens") or 0, c.get("output_tokens") or 0
            ci, cw = c.get("cached_input_tokens") or 0, c.get("cache_write_tokens") or 0
            usd = call_cost(cfg, c["model_key"], i, o, ci, cw)
            for bucket in (per_cve[c.get("cve") or "-"], per_agent[c.get("agent") or "-"], total):
                bucket["calls"] += 1 if c.get("http_status") == 200 else 0
                bucket["input_tokens"] += i
                bucket["cached_input_tokens"] += ci
                bucket["cache_write_tokens"] += cw
                bucket["output_tokens"] += o
                bucket["cost_usd"] += usd
    n = len([k for k in per_cve if k != "-"])
    return {"total": total, "per_cve": dict(per_cve), "per_agent": dict(per_agent), "mean_cost_per_cve": (total["cost_usd"] / n) if n else 0.0}


def estimate_run(summary: dict, n_cves: int) -> dict:
    """Projected cost of a full run from a smaller run's summary (e.g. the tuning set)."""
    n = len([k for k in summary["per_cve"] if k != "-"])
    if not n:
        return {"basis_cves": 0, "n_cves": n_cves, "estimated_cost_usd": None, "estimated_tokens": None}
    t = summary["total"]
    scale = n_cves / n
    return {
        "basis_cves": n, "n_cves": n_cves,
        "estimated_cost_usd": t["cost_usd"] * scale,
        "estimated_tokens": int((t["input_tokens"] + t["output_tokens"]) * scale),
    }
