"""Critic (LLM): checks the five labels against the Evidence for a FIXED list of contradiction
patterns drawn from the rubric (spec 6.6).

Code discards any finding that does not match a listed pattern, that names the wrong dimension
for its pattern, that recommends an invalid letter, or whose quote is not word for word in the
passage it names. Code adds the failures of the deterministic checks as findings of its own.
"""
from __future__ import annotations

import json
import re
from typing import Optional

from pydantic import BaseModel, ConfigDict

from .evidence import Evidence
from .leak_guard import part
from .llm import LLMClient
from .prompts import format_evidence, passage_map
from .rubric import Rubric
from . import rules
from .rules import quote_in_passage
from .schema import DIMS, LETTERS, MS_TAGS
from .scorers import COMMON_RULES, reader_table_text

AGENT = "critic"

# pattern id -> (dimension it concerns, the contradiction in prose)
PATTERNS: dict[str, tuple[str, str]] = {
    "C1": ("PAD", "The row is tagged depth-unknown but PAD is not Transient."),
    "C2": ("MS", "The MS scenario tag does not belong to the MS level (for example `declined` with Fixed)."),
    "C3": ("MS", "The root cannot be patched in the field (root_unpatchable) but MS is Fixed, and no recall or "
                 "replacement programme that reaches deployed units is quoted (MS rule 1)."),
    "C4": ("ES", "ES is Weaponized without a released tool or a numbered procedure for a logical attack (and without a "
                 "vendor E:F / E:H value); or a side-channel / fault-injection attack with no released tool is scored "
                 "above Demonstrated; or ES is Active without a KEV listing or a vendor v4.0 E:A with reported attacks."),
    "C5": ("ES", "ES is Demonstrated but no reference reports the result of the attack on the named product, there is "
                 "no reproducer, and the vendor did not set E:P."),
    "C6": ("AS", "AS is Architectural but the reason names none of the accepted evidence (catalog part, multi-maker "
                 "list, second maker named)."),
    "K1": ("HL", "HL was decided from whether a fix exists (or does not exist) instead of from the mechanism."),
    "K2": ("PAD", "PAD depth was inferred from a component or interface name (UART, JTAG, SPI flash, a chip), from the "
                  "word 'physical' or from the sophistication of the attack; no passage places the interface inside "
                  "the enclosure or states the physical action. Not this pattern: an active action against the chip "
                  "itself (a glitch on its supply, an EM probe on its package, fault injection into the package or "
                  "its bonding wires) is scored by that action under PAD rule 4: it places the chip."),
    "K3": ("AS", "AS was lowered because the CNA split the flaw into per-vendor CVEs, although the shared design is a "
                 "chip or standard used by more than one manufacturer."),
    "K4": ("ES", "The ES level was set from the NVD Exploit tag, CISA SSVC, a third-party E: value or a CAPEC "
                 "likelihood instead of from what a reference contains."),
    "K5": ("MS", "MS is Mitigated on operational or generic advice only (for example 'maintain physical control', "
                 "'use in a controlled environment', 'apply general security practices'); only a technical control "
                 "counts as a mitigation, so the row is Unremediated (advice-only)."),
}


ORDER = {"PAD": "SET", "ES": "TDWA", "HL": "VFH", "AS": "IPAC", "MS": "FPMU"}  # low -> high value


def direction_problem(pid: str, current: str, recommended: str) -> str:
    """'' if the recommendation goes the way its pattern says, otherwise the reason it does not."""
    fixed = {"C1": {"T"}, "K2": {"T"}, "C3": {"M", "U"}, "K3": {"A"}, "K5": {"U"}}
    if pid in fixed and recommended not in fixed[pid]:
        return f"pattern {pid} can only recommend {'/'.join(sorted(fixed[pid]))}, not {recommended}"
    lower = {"C4": "ES", "C5": "ES", "C6": "AS"}
    if pid in lower and current:
        order = ORDER[lower[pid]]
        if order.index(recommended) >= order.index(current):
            return f"pattern {pid} can only lower {lower[pid]} below {current}, not recommend {recommended}"
    return ""


class Finding(BaseModel):
    model_config = ConfigDict(extra="ignore")
    pattern_id: str
    dimension: str
    passage_id: str = ""
    quote: str = ""
    recommended_letter: str
    recommended_tag: str = ""
    explanation: str = ""


class CriticOut(BaseModel):
    model_config = ConfigDict(extra="ignore")
    findings: list[Finding] = []


INSTRUCTION = (
    "You are the critic in the H-SCORE v2 pipeline. You are given the five labels a scorer produced for one CVE, the "
    "Evidence they were scored from and the Reference reader's table. Check the labels against the Evidence for the "
    "contradiction patterns listed below, and for those patterns only. Report a finding only when the Evidence shows "
    "the contradiction. An empty list is a normal answer.")

FIELDS = ('{"findings": [{"pattern_id": "<one of the listed IDs>", "dimension": "PAD|ES|HL|AS|MS", "passage_id": '
          '"<target passage ID>", "quote": "<text copied word for word from that passage that shows the contradiction>", '
          '"recommended_letter": "<the letter the rubric gives>", "recommended_tag": "<MS scenario tag for an MS '
          'finding, otherwise empty>", "explanation": "<one sentence naming the rubric rule>"}]}')


def pattern_text() -> str:
    return "Contradiction patterns (the complete list):\n" + "\n".join(
        f"- {pid} ({dim}): {text}" for pid, (dim, text) in PATTERNS.items())


def labels_text(cells: dict) -> str:
    keep = ("letter", "confidence", "passage_id", "quote", "reason", "depth_unknown", "location_passage_id",
            "content_type", "reference", "source_unread", "w_vendor_asserted", "attacks_reported", "root_unpatchable",
            "as_unknown", "as_evidence", "ms_tag", "new_device_fix", "deployed_fix_passage_id")
    return "\n".join(f"{d}: " + json.dumps({k: cells[d][k] for k in keep if k in cells[d]}, ensure_ascii=False)
                     for d in DIMS if d in cells)


def critic_messages(rubric: Rubric, ev: Evidence, cells: dict, rows: list[dict],
                    excerpt_budget: Optional[int] = 12_000) -> list[dict]:
    system = {"role": "system", "parts": [
        part("system", INSTRUCTION + "\n\n" + COMMON_RULES + "\n\n" + pattern_text()),
        part("rubric", "# H-SCORE rubric v2.0 (general sections, then all five dimension sections)\n\n"
             + rubric.for_agent(list(DIMS)))]}
    target = "\n\n".join(["##### TARGET CVE: EVIDENCE #####\n" + format_evidence(ev, excerpt_budget),
                          reader_table_text(rows), "##### THE LABELS TO CHECK #####\n" + labels_text(cells)])
    ask = ("List every contradiction of the listed patterns that the Evidence shows in these labels. Reply with one "
           f"JSON object with exactly this shape (an empty list if there is none):\n{FIELDS}")
    return [system, {"role": "user", "parts": [part("target_evidence", target), part("instruction", ask)]}]


def premise_problem(pid: str, cells: dict, rows: list[dict], look: dict, terms: Optional[list[str]] = None) -> str:
    """'' if the label has the precondition the pattern describes, otherwise why it does not.
    C1-C6 restate deterministic checks, so their preconditions are read from the labels and the reader's table."""
    pad, es, as_, ms = (cells.get(d) or {} for d in ("PAD", "ES", "AS", "MS"))
    if pid == "C1" and not pad.get("depth_unknown"):
        return "C1 applies only to a row tagged depth-unknown"
    if pid == "C2" and ms.get("ms_tag") in MS_TAGS.get(ms.get("letter", ""), ()):
        return f"C2 does not apply: tag {ms.get('ms_tag')!r} belongs to MS = {ms.get('letter')}"
    if pid == "C3" and ms.get("letter") != "F":
        return f"C3 applies only when MS is Fixed, not {ms.get('letter') or 'empty'}"
    if pid == "C4":
        ok = [r for r in rows if r.get("category") != "source-unread" and r.get("quote_verified")]
        if es.get("letter") == "W":
            if any(r["category"] == rules.CAT_3A for r in ok):
                return "C4 does not apply: a verified reference is classified as released exploit code or tool (3a)"
            if any(r["category"] == rules.CAT_3B and not r.get("side_channel_or_fi") for r in ok):
                return "C4 does not apply: a verified reference is a numbered procedure for a logical attack (3b)"
            if es.get("w_vendor_asserted") and look.get("floor") in ("W", "A") and not look.get("kev"):
                return "C4 does not apply: W rests on the vendor's own E: value (w_vendor_asserted)"
        elif es.get("letter") == "A":
            if look.get("kev") or (look.get("active_needs_reported_attacks") and es.get("attacks_reported")):
                return "C4 does not apply: Active rests on the KEV listing or vendor E:A with reported attacks"
        else:
            return f"C4 applies only when ES is Weaponized or Active, not {es.get('letter') or 'empty'}"
    if pid == "C5" and es.get("letter") != "D":
        return f"C5 applies only when ES is Demonstrated, not {es.get('letter') or 'empty'}"
    if pid == "C6" and as_.get("letter") != "A":
        return f"C6 applies only when AS is Architectural, not {as_.get('letter') or 'empty'}"
    if pid == "C6" and (as_.get("as_evidence") or "none") != "none":
        return f"C6 does not apply: the label names its evidence ({as_.get('as_evidence')})"
    if pid == "K5" and ms.get("letter") != "M":
        return f"K5 applies only when MS is Mitigated, not {ms.get('letter') or 'empty'}"
    if pid == "K2" and pad.get("letter") not in ("E", "S"):
        return f"K2 applies only when PAD is Extended or Invasive, not {pad.get('letter') or 'empty'}"
    if pid == "K2" and terms and has_location_term(pad.get("quote") or "", terms):
        return "K2 does not apply: the PAD location quote states a physical action or place"
    return ""


def validate(findings: list[dict], cells: dict, ev: Evidence, rows: Optional[list[dict]] = None,
             look: Optional[dict] = None, terms: Optional[list[str]] = None) -> list[dict]:
    """Mark each finding valid or discarded (with the reason). Nothing is dropped silently."""
    pmap = passage_map(ev)
    rows, look = rows or [], look or {}
    out = []
    for f in findings:
        f = dict(f)
        pid, dim, letter = f.get("pattern_id", ""), f.get("dimension", ""), f.get("recommended_letter", "")
        why = ""
        if pid not in PATTERNS:
            why = f"pattern {pid!r} is not in the fixed list"
        elif dim != PATTERNS[pid][0]:
            why = f"pattern {pid} concerns {PATTERNS[pid][0]}, not {dim!r}"
        elif letter not in LETTERS[dim]:
            why = f"{letter!r} is not a {dim} letter"
        elif f.get("recommended_tag") and dim == "MS" and f["recommended_tag"] not in MS_TAGS.get(letter, ()):
            why = f"MS tag {f['recommended_tag']!r} does not belong to MS = {letter}"
        elif direction_problem(pid, (cells.get(dim) or {}).get("letter", ""), letter):
            why = direction_problem(pid, (cells.get(dim) or {}).get("letter", ""), letter)
        elif premise_problem(pid, cells, rows, look, terms):
            why = premise_problem(pid, cells, rows, look, terms)
        else:
            ok, reason = quote_in_passage(f.get("quote") or "", f.get("passage_id") or "", pmap)
            if not ok:
                why = reason if (f.get("quote") or "").strip() else "no quote"
        f["valid"], f["discard_reason"] = not why, why
        f["current_letter"] = (cells.get(dim) or {}).get("letter", "") if dim in DIMS else ""
        f["disputes_label"] = bool(f["valid"] and f["current_letter"] != letter)
        f.setdefault("effect", "none")
        f.setdefault("changed_letter", False)
        out.append(f)
    return out


def review(client: LLMClient, rubric: Rubric, ev: Evidence, cells: dict, rows: list[dict],
           round_no: int, excerpt_budget: Optional[int] = 12_000, look: Optional[dict] = None,
           terms: Optional[list[str]] = None) -> list[dict]:
    reply = client.call(AGENT, critic_messages(rubric, ev, cells, rows, excerpt_budget), CriticOut, cve=ev.cve)
    return [{**f, "round": round_no, "source": "critic"}
            for f in validate(reply["findings"], cells, ev, rows, look, terms)]


def has_location_term(text: str, terms: list[str]) -> bool:
    """A whole-word match of any term (or its plural / -ed / -ing form), case-insensitive."""
    for t in terms:
        words = r"\s+".join(re.escape(w) for w in t.split())
        if re.search(rf"(?<![\w-]){words}(?:s|es|ed|ing)?(?![\w])", text, re.I):
            return True
    return False


def location_findings(cells: dict, terms: list[str], round_no: int) -> list[dict]:
    """PAD Extended / Invasive whose location quote contains none of the location or action terms: code adds
    a K2 finding instead of accepting the passage."""
    pad = cells.get("PAD") or {}
    if pad.get("letter") not in ("E", "S") or not terms:
        return []
    if has_location_term(pad.get("quote") or "", terms):
        return []
    return [{"pattern_id": "K2", "dimension": "PAD", "passage_id": pad.get("location_passage_id", ""),
             "quote": pad.get("quote", ""), "recommended_letter": "T", "recommended_tag": "",
             "explanation": (f"code check: the PAD {pad['letter']} location quote names no physical action or place "
                             "(none of the configured location / action terms), so it does not place the interface "
                             "inside the enclosure or state the physical action (PAD rules 3 and 4)"),
             "round": round_no, "source": "code-location-terms", "valid": True, "discard_reason": "",
             "current_letter": pad["letter"], "disputes_label": True, "effect": "none", "changed_letter": False}]


def code_findings(check_failures: list[dict], round_no: int) -> list[dict]:
    """The deterministic check failures, as findings."""
    return [{"pattern_id": c["check"], "dimension": c["dim"], "explanation": c["message"], "round": round_no,
             "source": "code", "valid": True, "discard_reason": "", "recommended_letter": "", "disputes_label": False,
             "effect": "none", "changed_letter": False}
            for c in check_failures]


def finding_text(f: dict) -> str:
    """How a finding is shown to the scorer that re-scores the dimension."""
    if f["source"] == "code":
        return f"Code check {f['pattern_id']} failed: {f['explanation']}"
    pid = f["pattern_id"]
    who = "Code" if f["source"] == "code-location-terms" else "The reviewer"
    return (f"Pattern {pid}: {PATTERNS[pid][1]}\n{who}'s explanation: {f.get('explanation', '')}\n"
            f"Quoted from passage {f.get('passage_id') or 'none'}: \"{f.get('quote', '')}\"\n"
            f"Recommended: {f['dimension']} = {f['recommended_letter']}"
            + (f" with tag {f['recommended_tag']}" if f.get("recommended_tag") else "") + "."
            + (" If another TARGET passage states the physical action or places the interface inside the enclosure, "
               "give that passage as location_passage_id and quote it; if none does, the row is depth-unknown (T)."
               if f["source"] == "code-location-terms" else ""))
