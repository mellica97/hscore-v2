"""Reference reader (LLM, feeds ES): classifies what each reference contains.

An unreadable reference is `source-unread` without a model call. Two references
with identical extracted text are classified once. A row can support an ES
level only if its quote is word for word in that reference.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from .evidence import Evidence, Reference
from .llm import ItemFailed, LLMClient
from .rubric import Rubric
from .prompts import passage_map
from .rules import quote_in_passage
from .scorers import QuoteRepairOut, ReaderOut, quote_repair_messages, reader_messages

AGENT = "reference_reader"
REPAIR_AGENT = "reference_reader_quote_repair"


def _row(ref: Reference, **kw) -> dict:
    base = {"id": ref.id, "url": ref.url, "origin": ref.origin, "nvd_tags": ref.nvd_tags,
            "category": "source-unread", "named_product_attacked": False, "result_reported": False,
            "side_channel_or_fi": False, "passage_id": "", "quote": "", "quote_verified": False, "unreadable_reason": "",
            "via_archive": ref.page.via_archive, "failed": False, "quote_repaired": False}
    base.update(kw)
    return base


def classify_reference(client: LLMClient, rubric: Rubric, ev: Evidence, ref: Reference,
                       excerpt_budget: Optional[int]) -> dict:
    if not ref.page.readable or not ref.excerpts:
        return _row(ref, unreadable_reason=ref.page.unreadable_reason or "no text")
    try:
        out = client.call(AGENT, reader_messages(rubric, ev, ref, excerpt_budget), ReaderOut, cve=ev.cve)
    except ItemFailed as e:
        return _row(ref, unreadable_reason=f"reader call failed: {str(e)[:120]}", failed=True)
    mine = {k: p for k, p in passage_map(ev).items() if p.ref_id == ref.id}  # only this reference's passages
    ok, _ = quote_in_passage(out["quote"], out.get("passage_id") or "", mine)
    repaired = False
    if not ok and mine:  # one repair prompt: show the passage and ask for an exact sentence from it
        pid = (out.get("passage_id") or "").strip().strip("[]")
        shown = [mine[pid]] if pid in mine else list(mine.values())
        try:
            fix = client.call(REPAIR_AGENT, quote_repair_messages(ev, ref, shown, out), QuoteRepairOut, cve=ev.cve)
            ok, _ = quote_in_passage(fix["quote"], fix.get("passage_id") or "", mine)
            if ok:
                out = {**out, "passage_id": fix["passage_id"].strip().strip("[]"), "quote": fix["quote"]}
                repaired = True
        except ItemFailed:
            ok = False
    return _row(ref, **out, quote_verified=ok, quote_repaired=repaired)


def read_references(client: LLMClient, rubric: Rubric, ev: Evidence, excerpt_budget: Optional[int] = 12_000,
                    workers: int = 4) -> list[dict]:
    """One row per reference, in reference order."""
    by_text: dict[str, Reference] = {}
    for r in ev.references:
        if r.page.readable and r.excerpts:
            by_text.setdefault(r.page.text_sha256, r)
    unique = list(by_text.values())
    with ThreadPoolExecutor(max_workers=workers) as pool:
        done = dict(zip((r.page.text_sha256 for r in unique),
                        pool.map(lambda r: classify_reference(client, rubric, ev, r, excerpt_budget), unique)))
    rows = []
    for r in ev.references:
        if r.page.readable and r.excerpts:
            first = done[r.page.text_sha256]
            if first["id"] == r.id:
                rows.append(first)
            else:  # same text under another URL: same classification, pointing at this reference's own passage
                pm = passage_map(ev)
                src = pm.get(first.get("passage_id", ""))
                twin = next((k for k, p in pm.items() if src and p.ref_id == r.id and p.text == src.text), "")
                rows.append({**first, "id": r.id, "url": r.url, "origin": r.origin, "nvd_tags": r.nvd_tags,
                             "same_text_as": first["id"], "passage_id": twin or first.get("passage_id", ""),
                             "quote_verified": bool(first["quote_verified"] and twin)})
        else:
            rows.append(_row(r, unreadable_reason=r.page.unreadable_reason or "no text"))
    return rows
