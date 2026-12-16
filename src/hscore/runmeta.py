"""Run guards and run metadata: pinned inputs, the largest prompts (for the context check), and the
model block of a run manifest."""
from __future__ import annotations

import copy
from pathlib import Path
from typing import Optional

from . import critic as critic_mod
from .config import Config
from .evidence import Evidence
from .leak_guard import LeakGuard
from .rubric import Rubric
from .schema import DIMS
from .scorers import reader_messages, reader_table_text, scorer_messages

GATEWAY = "CyVerse AI2S gateway (OpenAI-compatible)"


def input_problems(cfg: Config, rubric: Rubric, fewshot_sha256: str, snapshot_sha256: Optional[str],
                   offline: bool) -> list[str]:
    """Differences from the inputs pinned in config.yaml. The snapshot pin is required for offline runs;
    an online run builds (or extends) the snapshot, so its digest is recorded rather than checked."""
    pins = cfg.pinned_inputs
    out = []
    if pins.rubric_sha256 and pins.rubric_sha256 != rubric.sha256:
        out.append(f"rubric sha256 is {rubric.sha256}, config.yaml pins {pins.rubric_sha256}")
    if pins.fewshot_sha256 and pins.fewshot_sha256 != fewshot_sha256:
        out.append(f"few-shot file sha256 is {fewshot_sha256}, config.yaml pins {pins.fewshot_sha256}")
    if offline:
        if not cfg.snapshot.sha256:
            out.append("offline run, but config.yaml pins no snapshot digest (snapshot.sha256)")
        elif snapshot_sha256 != cfg.snapshot.sha256:
            out.append(f"snapshot {cfg.snapshot.pinned} digest is {snapshot_sha256}, config.yaml pins {cfg.snapshot.sha256}")
    return out


def _candidates(evidence: dict[str, Evidence], k: int) -> dict[str, Evidence]:
    """The CVEs with the most evidence text in total and in a single reference (where the largest prompts are)."""
    live = {c: ev for c, ev in evidence.items() if not ev.rejected}
    total = sorted(live, key=lambda c: -sum(len(e.text) for r in live[c].references for e in r.excerpts))
    single = sorted(live, key=lambda c: -max([sum(len(e.text) for e in r.excerpts) for r in live[c].references] or [0]))
    many = sorted(live, key=lambda c: -len(live[c].references))
    keep = list(dict.fromkeys(total[:k] + single[:k] + many[:k]))
    return {c: live[c] for c in keep}


def largest_prompts(cfg: Config, rubric: Rubric, doc: dict, evidence: dict[str, Evidence],
                    guard: LeakGuard, k: int = 15) -> list[tuple[str, str, list[dict]]]:
    """For each agent, the largest prompt this run would send, as plain chat messages: [(agent, cve, msgs)].
    The fixed part of each agent's prompt is the same for every CVE, so the largest prompt is the one with
    the largest CVE-specific part; only the CVEs with the most evidence are measured."""
    budget, lst = cfg.prompt.target_excerpt_chars, cfg.prompt.fewshot_list
    best: dict[str, tuple[int, str, list[dict]]] = {}
    evidence = _candidates(evidence, k)

    def consider(agent, cve, msgs):
        plain, _ = guard.process(msgs, target_cve=cve)
        size = sum(len(m["content"]) for m in plain)
        if agent not in best or size > best[agent][0]:
            best[agent] = (size, cve, plain)

    dummy = {d: {"letter": "", "confidence": "Medium", "passage_id": "P1", "quote": "x" * 300, "reason": "x" * 300}
             for d in DIMS}
    for cve, ev in evidence.items():
        if ev.rejected:
            continue
        rows = [{"id": r.id, "url": r.url, "origin": r.origin, "category": "descriptive-analysis-only",
                 "named_product_attacked": False, "result_reported": False, "side_channel_or_fi": False,
                 "passage_id": "P1", "quote": "x" * 300, "quote_verified": True} for r in ev.references]
        extra = {"ES": "### Lookup facts\n" + "x" * 600 + "\n\n" + reader_table_text(rows), "MS": "x" * 400}
        for dim in DIMS:
            consider(f"{dim.lower()}_scorer", cve, scorer_messages(dim, rubric, doc, ev, list_name=lst,
                                                                  excerpt_budget=budget, extra_facts=extra.get(dim, "")))
        for ref in ev.references:
            if ref.page.readable and ref.excerpts:
                consider("reference_reader", cve, reader_messages(rubric, ev, ref, cfg.prompt.reader_excerpt_chars))
        consider("critic", cve, critic_mod.critic_messages(rubric, ev, copy.deepcopy(dummy), rows, budget))
    return [(agent, cve, msgs) for agent, (_, cve, msgs) in sorted(best.items())]


def model_block(cfg: Config, model_key: str, probe_info: Optional[dict] = None) -> dict:
    m = cfg.models[model_key]
    if m.endpoint == "local" and probe_info:
        from .local_models import manifest_block
        return {"key": model_key, **manifest_block(probe_info)}
    return {"key": model_key, "model": m.name, "endpoint": m.endpoint,
            "server": GATEWAY if m.endpoint == "gateway" else (m.server or ""), "server_version": "",
            "quantization": m.quantization or "provider-hosted (not disclosed)", "gpu": m.gpu or "provider-hosted",
            "context_length": m.context_length, "context_source": "config.yaml" if m.context_length else "not reported"}


def snapshot_root(cache_dir: Path, snapshot_id: str) -> Path:
    return cache_dir / "snapshots" / snapshot_id
