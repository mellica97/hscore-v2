"""Arbitrator (LLM plus code): settles what the critic still disputes after the one re-score.

For each remaining dispute the arbitrator may only KEEP the label or ADOPT the validated critic
recommendation. It cannot choose a third letter: the reply schema has no letter field, and code
applies the decision.
"""
from __future__ import annotations

import json
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict

from .critic import PATTERNS
from .evidence import Evidence
from .leak_guard import part
from .llm import ItemFailed, LLMClient
from .prompts import format_evidence
from .rubric import Rubric
from .scorers import COMMON_RULES

AGENT = "arbitrator"


class ArbiterOut(BaseModel):
    model_config = ConfigDict(extra="ignore")
    decision: Literal["keep", "adopt"]
    confident: bool
    reason: str


INSTRUCTION = (
    "You are the arbitrator in the H-SCORE v2 pipeline. A scorer gave a label for one dimension of one CVE, a critic "
    "disputes it, and the scorer has already re-scored once. Decide from the Evidence and the rubric which of the two "
    "is right. You have exactly two choices: KEEP the scorer's label, or ADOPT the critic's recommended letter. You "
    "cannot propose any other letter. Set confident = false if the Evidence does not settle it.")


def arbiter_messages(dim: str, rubric: Rubric, ev: Evidence, cell: dict, finding: dict,
                     excerpt_budget: Optional[int] = 12_000) -> list[dict]:
    system = {"role": "system", "parts": [
        part("system", INSTRUCTION + "\n\n" + COMMON_RULES),
        part("rubric", "# H-SCORE rubric v2.0 (general sections, then the full section for this dimension)\n\n"
             + rubric.for_agent([dim]))]}
    label = {k: v for k, v in cell.items() if k not in ("label_status", "source")}
    target = "\n\n".join([
        "##### TARGET CVE: EVIDENCE #####\n" + format_evidence(ev, excerpt_budget),
        f"##### THE SCORER'S {dim} LABEL #####\n" + json.dumps(label, ensure_ascii=False),
        "##### THE CRITIC'S FINDING #####\n"
        f"Pattern {finding['pattern_id']}: {PATTERNS[finding['pattern_id']][1]}\n"
        f"Explanation: {finding.get('explanation', '')}\n"
        f"Quoted from passage {finding.get('passage_id')}: \"{finding.get('quote', '')}\"\n"
        f"Recommended letter: {finding['recommended_letter']}"
        + (f" (tag {finding['recommended_tag']})" if finding.get("recommended_tag") else "")])
    ask = (f"KEEP the scorer's {dim} label or ADOPT the critic's recommended letter? Reply with one JSON object with "
           'exactly these fields:\n{"decision": "keep|adopt", "confident": true|false, "reason": "<1-2 sentences '
           'naming the rubric rule and the evidence>"}')
    return [system, {"role": "user", "parts": [part("target_evidence", target), part("instruction", ask)]}]


def arbitrate(client: LLMClient, rubric: Rubric, ev: Evidence, cells: dict, dispute: dict,
              excerpt_budget: Optional[int] = 12_000, require_confidence: bool = True) -> dict:
    """Decide one dispute and apply it to `cells` in place. Returns the arbitration record.
    With `require_confidence`, only a confident "adopt" changes the letter; an unconfident one keeps
    the label and leaves the dispute unresolved (it goes to the review queue)."""
    dim = dispute["dimension"]
    rec = {"dimension": dim, "pattern_id": dispute["pattern_id"], "label_before": cells[dim]["letter"],
           "critic_recommended": dispute["recommended_letter"], "decision": "", "confident": False,
           "reason": "", "label_after": cells[dim]["letter"], "resolved": False, "applied": False}
    try:
        out = client.call(AGENT, arbiter_messages(dim, rubric, ev, cells[dim], dispute, excerpt_budget),
                          ArbiterOut, cve=ev.cve)
    except ItemFailed as e:
        rec["reason"] = f"arbitrator call failed: {str(e)[:160]}"
        return rec
    rec.update(decision=out["decision"], confident=bool(out["confident"]), reason=out["reason"],
               resolved=bool(out["confident"]))
    if out["decision"] == "adopt" and require_confidence and not out["confident"]:
        rec["reason"] = f"{out['reason']} [not confident: label kept, sent to review]"
        return rec
    if out["decision"] == "adopt":  # code applies it: only the validated recommendation, never a third letter
        rec["applied"] = True
        cell = cells[dim]
        cell["letter"] = dispute["recommended_letter"]
        note = f"[arbitrator adopted critic finding {dispute['pattern_id']}: {out['reason']}]"
        if dim == "ES":
            cell["rationale"] = f"{cell.get('rationale', '')} {note}".strip()
        else:
            cell["reason"] = f"{cell.get('reason', '')} {note}".strip()
        if dim == "MS" and dispute.get("recommended_tag"):
            cell["ms_tag"] = dispute["recommended_tag"]
        if dim == "PAD" and dispute["recommended_letter"] == "T" and dispute["pattern_id"] in ("K2", "C1"):
            cell["depth_unknown"], cell["confidence"] = True, "Low"
        if dispute.get("passage_id"):
            cell["passage_id"], cell["quote"] = dispute["passage_id"].strip().strip("[]"), dispute.get("quote", "")
            if dim == "PAD":
                cell["location_passage_id"] = cell["passage_id"] if cell["letter"] in ("E", "S") else ""
        rec["label_after"] = cell["letter"]
    return rec
