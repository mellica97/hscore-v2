"""Reply schemas and prompts for the LLM agents: the Reference reader and the five scorers.

Every prompt has the same structure (spec 6.2):
  system message  = agent instruction + rubric (general sections + the agent's
                    full dimension section) + that dimension's few-shot examples
                    -> identical for every CVE, so the gateway can cache it
  user message    = the target CVE's Evidence + the reply instruction
Models pick letters and tags only; code computes scores, label status and vectors.
"""
from __future__ import annotations

import json
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict

from . import fewshot
from .evidence import Evidence, Reference
from .leak_guard import part
from .prompts import format_evidence, format_facts, format_record_passages, format_reference, passages
from .rubric import Rubric
from .rules import READER_CATEGORIES

Conf = Literal["High", "Medium", "Low"]


class _Out(BaseModel):
    model_config = ConfigDict(extra="ignore")


class FindingAssessment(_Out):
    precondition_holds: bool
    quote_shows_it: bool
    decision: Literal["keep", "change"]
    why: str = ""


class _Scored(_Out):
    confidence: Conf
    passage_id: str = ""
    quote: str = ""
    reason: str
    finding_assessment: Optional[FindingAssessment] = None


class PADOut(_Scored):
    letter: Literal["T", "E", "S"]
    path_scored: str
    depth_unknown: bool
    location_passage_id: str = ""


class HLOut(_Scored):
    letter: Literal["V", "F", "H"]
    root_unpatchable: bool


class ASOut(_Scored):
    letter: Literal["I", "P", "A", "C"]
    as_unknown: bool
    as_evidence: Literal["catalog part", "multi-maker list", "second maker named", "none"]


class ESOut(_Out):
    """The ES scorer returns the parts of the reason as separate fields; code assembles the reason string."""
    letter: Literal["T", "D", "W", "A"]
    confidence: Conf
    content_type: str
    passage_id: str = ""
    quote: str = ""
    reference: str = ""
    rationale: str = ""
    source_unread: bool
    w_vendor_asserted: bool
    attacks_reported: bool = False
    finding_assessment: Optional[FindingAssessment] = None


class MSOut(_Scored):
    letter: Literal["F", "P", "M", "U"]
    ms_tag: Literal["direct", "upstream", "unversioned", "partial-coverage", "rollout-unverified",
                    "vendor-mitigation", "not-vendor-delivered", "declined", "end-of-life", "no-response",
                    "fix-pending", "advice-only", "unknown"]
    new_device_fix: bool
    deployed_fix_passage_id: str = ""


class ReaderOut(_Out):
    category: Literal[READER_CATEGORIES]  # type: ignore[valid-type]
    named_product_attacked: bool
    result_reported: bool
    side_channel_or_fi: bool
    passage_id: str = ""
    quote: str


class QuoteRepairOut(_Out):
    passage_id: str
    quote: str


SCHEMAS = {"PAD": PADOut, "ES": ESOut, "HL": HLOut, "AS": ASOut, "MS": MSOut}
AGENT = {"PAD": "pad_scorer", "ES": "es_scorer", "HL": "hl_scorer", "AS": "as_scorer", "MS": "ms_scorer"}

COMMON_RULES = """Rules for every answer:
- Score only from the Evidence given for the target CVE. Never use outside knowledge of the CVE, the product or the researchers.
- Quotes may come ONLY from the TARGET passages: the text between a `<<<TARGET Pn` marker and its `TARGET Pn>>>` marker. Never quote from the rubric, from the instructions or from the calibration examples (their passages are marked [E1], [E2], ... inside `((( )))`).
- Give `passage_id` (for example "P4") and `quote`. The quote must be copied word for word from that one passage: one continuous stretch of text, with no ellipsis, no paraphrase and nothing added. Labels such as "GitHub repository:", "Description:" or "Files (12):" are not part of the text and cannot be quoted. The NVD Exploit tag and the other pointer lines are not passages and cannot be quoted.
- Mark confidence Low when a level rests on a default, an unreadable source, a missing description or an unverified artifact.
- Keep the reason to one or two sentences that name the rubric rule and the evidence.
- Reasons are non-procedural: name the source, the product, the rule and the result. Never restate attack steps, commands or payloads.
- You choose letters and tags only. Never compute a score, a label status or a vector string.
- Reply with one JSON object and nothing else."""

INSTRUCTION = {
    "PAD": "You score Physical Access Depth (PAD) for one CVE with the H-SCORE rubric v2.0 below.",
    "HL": ("You score Hardware Layer (HL) for one CVE with the H-SCORE rubric v2.0 below. Decide from the mechanism "
           "only, never from whether a fix exists. Also report root_unpatchable: true when the root is a "
           "Hardware-layer defect, or code frozen in mask ROM or immutable silicon."),
    "AS": "You score Attack Spread (AS) for one CVE with the H-SCORE rubric v2.0 below.",
    "ES": ("You score Evidence Strength (ES) for one CVE with the H-SCORE rubric v2.0 below. You are given the "
           "lookup facts (CISA KEV, the product vendor's own CVSS E: value) and a table in which every reference "
           "has already been classified by its content. Apply the ES sources in order and take the highest level "
           "supported. You may not exceed what the classified references and the vendor E: value support. The NVD "
           "Exploit tag, CISA SSVC, third-party E: values and CAPEC are pointers and never set the level."),
    "MS": ("You score Mitigation Status (MS) for one CVE with the H-SCORE rubric v2.0 below. You are given HL's "
           "root_unpatchable value. Apply rule 1 first, then rules 3 to 5, the coverage test and the new-device "
           "rule, and return the scenario tag. A vendor CVSS RL value is a pointer only."),
    "READER": ("You classify what ONE reference contains for one CVE, using the table \"Classifying a reference\" in "
               "the Evidence Strength section of the H-SCORE rubric v2.0 below. Classify the content you are shown, "
               "never the NVD tag. You do not choose an ES level."),
}

FIELDS = {
    "PAD": '{"letter": "T|E|S", "confidence": "High|Medium|Low", "location_passage_id": "<the target passage that states the physical action or places the interface inside the enclosure; EMPTY if no passage does>", "passage_id": "<target passage ID such as P4; for E or S it must be the same as location_passage_id>", "quote": "<text copied word for word from that passage>", "reason": "<1-2 sentences naming the PAD rule>", "path_scored": "<which attack path was scored>", "depth_unknown": true|false}',
    "HL": '{"letter": "V|F|H", "confidence": "High|Medium|Low", "passage_id": "<target passage ID such as P4>", "quote": "<text copied word for word from that passage>", "reason": "<1-2 sentences naming the HL rule>", "root_unpatchable": true|false}',
    "AS": '{"letter": "I|P|A|C", "confidence": "High|Medium|Low", "passage_id": "<target passage ID such as P4>", "quote": "<text copied word for word from that passage>", "reason": "<1-2 sentences naming the AS rule>", "as_unknown": true|false, "as_evidence": "catalog part|multi-maker list|second maker named|none"}',
    "ES": '{"letter": "T|D|W|A", "confidence": "High|Medium|Low", "content_type": "<content type from the rubric table, e.g. demonstration on the named product>", "passage_id": "<the passage ID of the table row you rely on; empty only for T or a lookup>", "quote": "<text copied word for word from that passage, e.g. the quote of that row or a file name in it; empty only for T or a lookup>", "reference": "<the reference ID and URL the level rests on, e.g. R2 https://...; empty for T>", "rationale": "<one sentence: the ES source number that applies and why; no attack steps>", "source_unread": true|false, "w_vendor_asserted": true|false, "attacks_reported": true|false}',
    "MS": '{"letter": "F|P|M|U", "confidence": "High|Medium|Low", "ms_tag": "direct|upstream|unversioned|partial-coverage|rollout-unverified|vendor-mitigation|not-vendor-delivered|declined|end-of-life|no-response|fix-pending|advice-only|unknown", "passage_id": "<target passage ID; empty only for tag unknown>", "quote": "<text copied word for word from that passage; empty only for tag unknown>", "reason": "<1-2 sentences naming the MS rule; do not write the tag here>", "new_device_fix": true|false, "deployed_fix_passage_id": "<a passage showing that a fix reaches already-deployed units; EMPTY if none>"}',
    "READER": '{"category": "' + "|".join(c for c in READER_CATEGORIES if c != "source-unread") + '", "named_product_attacked": true|false, "result_reported": true|false, "side_channel_or_fi": true|false, "passage_id": "<ID of the passage of this reference you quote, e.g. P7>", "quote": "<one exact sentence copied word for word from that passage showing why; the file name for a released tool>"}',
}

DIM_NOTES = {
    "PAD": ("Extended or Invasive needs a passage that states the physical action or places the interface inside the "
            "enclosure: give it as location_passage_id and quote from it. If no passage does that, leave "
            "location_passage_id empty; the row is then depth-unknown and is computed as Transient (rules 3 and 4). "
            "Do not infer a location from a component name, from the word \"physical\", from \"sophisticated\" or "
            "from the kind of attack."),
    "ES": ("Return the parts of the reason as separate fields (content_type, passage_id, quote, reference, rationale). "
           "Code writes the reason string from them."),
    "MS": ("Return ms_tag as its own field; code writes the \"[MS tag: ...]\" prefix. If the fix exists only in new "
           "devices or new silicon, set new_device_fix = true: MS can then be Fixed only if a passage shows the fix "
           "reaches already-deployed units (give it as deployed_fix_passage_id)."),
    "HL": "", "AS": "",
}

READER_NOTES = """Category meanings (from the rubric table):
- released-exploit-code-or-tool: a repository, script, module or hardware design that performs the attack for this CVE; you can point to the file (3a).
- numbered-procedure-logical-attack: ordered, device-specific steps with concrete actions and a statement that it worked; not side-channel or fault injection (3b).
- demonstration-on-named-product: the text says the attack WAS carried out on the product named in this CVE and reports the result (6a).
- reproducer-or-crash-input: a syz/C reproducer link, an OSS-Fuzz testcase, a triggering unit test, an attached crash input (6b).
- partial-replication-steps: concrete commands for the named product, but a step is left unspecified.
- scanner-or-enumerator: code that lists or detects the weakness but does not perform the attack.
- descriptive-analysis-only: describes the flaw and how it could be triggered; no statement that the attack was carried out.
- demonstration-on-different-product: the work was done on another device or chip.
- vendor-statement: vendor statement, response page, press article or plain advisory; no technical demonstration.
- crash-report-without-reproducer: a fuzzer report or stack trace only.
Flags: named_product_attacked = the product named in this CVE is the one attacked in this reference; result_reported = the reference states the outcome of carrying out the attack; side_channel_or_fi = the attack is a side-channel or fault-injection attack."""


def _examples_parts(doc: dict, dim: str, list_name: str) -> list[dict]:
    shots = fewshot.select(doc, dim, list_name)
    parts = [part("instruction",
                  f"Calibration examples for {dim} ({len(shots)}, from the tuning set). Each shows a shortened Evidence "
                  "between EXAMPLE EVIDENCE markers, with its passages numbered [E1], [E2], ... inside ((( ))), and then "
                  "the reference answer. The examples leave out `confidence` and the free-text `path_scored`, and leave "
                  "out the passage and quote fields where the reference has no verbatim quote. Your answer must include "
                  "every field. Example text is "
                  "never quotable: your quote must come from a TARGET passage ([P1], [P2], ...) of the target CVE.")]
    for i, s in enumerate(shots, 1):
        parts.append(part("fewshot_input", f"### Example {i}\n{s['input']}"))
        parts.append(part("fewshot_output", f"### Example {i}: reference answer\n{json.dumps(s['output'], ensure_ascii=False)}"))
    return parts


def scorer_messages(dim: str, rubric: Rubric, doc: dict, ev: Evidence, *, list_name: str = "core",
                    excerpt_budget: Optional[int] = 12_000, extra_facts: str = "", finding: str = "") -> list[dict]:
    """Messages for one scorer. `extra_facts` carries code-derived facts for ES and MS;
    `finding` attaches a critic finding when a dimension is re-scored."""
    system = {"role": "system", "parts": [
        part("system", INSTRUCTION[dim] + "\n\n" + COMMON_RULES),
        part("rubric", "# H-SCORE rubric v2.0 (general sections, then the full section for this dimension)\n\n"
             + rubric.for_agent([dim])),
        *_examples_parts(doc, dim, list_name)]}
    if dim == "ES":
        body = (format_facts(ev) + "\n\nTARGET PASSAGES (quotes may come only from the text between <<<TARGET Pn and "
                "TARGET Pn>>> markers; the reference passages are in the classification table below):\n"
                + format_record_passages(passages(ev)))
    else:
        body = format_evidence(ev, excerpt_budget)
    target = "##### TARGET CVE: EVIDENCE #####\n" + body + (f"\n\n{extra_facts}" if extra_facts else "")
    ask = (f"Score {dim} for the target CVE above, from its Evidence only. "
           + (DIM_NOTES[dim] + " " if DIM_NOTES[dim] else "")
           + f"Reply with one JSON object with exactly these fields:\n{FIELDS[dim]}")
    user_parts = [part("target_evidence", target)]
    if finding:
        user_parts.append(part("target_evidence", "### A finding was raised about your previous answer\n" + finding))
        ask += ("\n\nCheck the finding before you answer. Look up the rubric rule it cites: does that rule's "
                "precondition hold for your label, and does the quoted passage show the contradiction? Keep your letter "
                "if the precondition does not hold or the quote does not show it. Change the letter only if the rule, "
                "applied to the Evidence, gives a different letter. Do not change an answer only because a finding "
                "suggests it. Add this field to the JSON object:\n"
                '"finding_assessment": {"precondition_holds": true|false, "quote_shows_it": true|false, '
                '"decision": "keep|change", "why": "<one sentence naming the rule>"}')
    user_parts.append(part("instruction", ask))
    return [system, {"role": "user", "parts": user_parts}]


def reader_messages(rubric: Rubric, ev: Evidence, ref: Reference, excerpt_budget: Optional[int] = 12_000) -> list[dict]:
    system = {"role": "system", "parts": [
        part("system", INSTRUCTION["READER"] + "\n\n" + COMMON_RULES.replace(
            "- Keep the reason to one or two sentences that name the rubric rule and the evidence.\n", "")
             + "\n\n" + READER_NOTES),
        part("rubric", "# H-SCORE rubric v2.0 (general sections, then the full Evidence Strength section)\n\n"
             + rubric.for_agent(["ES"]))]}
    products = ", ".join(ev.nvd.products[:8]) or "none listed"
    ps = passages(ev)
    target = "\n".join([
        "##### TARGET CVE #####", f"CVE: {ev.cve}", "Description (NVD), for context only:",
        ev.nvd.description or "(no description)", f"Affected products (NVD CPE): {products}", "",
        "##### THE REFERENCE TO CLASSIFY (quote only from its passages) #####",
        format_reference(ref, ps, excerpt_budget)])
    ask = ("Classify what this one reference contains for the target CVE. Reply with one JSON object with exactly "
           f"these fields:\n{FIELDS['READER']}")
    return [system, {"role": "user", "parts": [part("target_evidence", target), part("instruction", ask)]}]


def reader_table_text(rows: list[dict]) -> str:
    lines = ["### Reference classification table (from the Reference reader; one row per reference)"]
    for r in rows:
        if r["category"] == "source-unread":
            lines.append(f"[{r['id']}] {r['url']} | source-unread ({r.get('unreadable_reason') or 'could not be classified'})")
            continue
        lines.append(
            f"[{r['id']}] {r['url']} | found via: {r['origin']} | category: {r['category']} | "
            f"named_product_attacked: {str(r['named_product_attacked']).lower()} | result_reported: "
            f"{str(r['result_reported']).lower()} | side_channel_or_fi: {str(r['side_channel_or_fi']).lower()} | "
            + (f"passage {r.get('passage_id')}, quote verified in that passage:\n"
               f"<<<TARGET {r.get('passage_id')}\n{r.get('quote', '')}\nTARGET {r.get('passage_id')}>>>"
               if r.get("quote_verified") else
               "quote NOT found in the passage it names: this row cannot support a level"))
    return "\n".join(lines) if rows else lines[0] + "\n(no references)"


def quote_repair_messages(ev: Evidence, ref: Reference, shown: list, previous: dict) -> list[dict]:
    """One repair prompt for a Reference-reader quote that was not word for word in its passage."""
    system = {"role": "system", "parts": [part("system", (
        "You correct one quotation. You are given passages of one reference and a classification of that reference. "
        "The quotation given with the classification was not word for word in the passage. Reply with ONE exact "
        "sentence copied word for word from ONE of the passages shown, the sentence that best supports the "
        "classification. Copy it character for character: no ellipsis, no paraphrase, nothing added. Text may come "
        "only from between a `<<<TARGET Pn` marker and its `TARGET Pn>>>` marker. Reply with one JSON object and nothing else."))]}
    blocks = "\n".join(f"[{p.id}] {p.label}\n<<<TARGET {p.id}\n{p.text}\nTARGET {p.id}>>>" for p in shown)
    target = "\n".join([
        "##### TARGET CVE #####", f"CVE: {ev.cve}", f"Reference {ref.id}: {ref.url}",
        f"Classification: {previous.get('category')} (named_product_attacked: {str(previous.get('named_product_attacked')).lower()}, "
        f"result_reported: {str(previous.get('result_reported')).lower()})",
        "The quotation that was not found:", f"<<<\n{previous.get('quote', '')}\n>>>", "",
        "##### PASSAGES OF THIS REFERENCE #####", blocks])
    ask = 'Reply with one JSON object with exactly these fields:\n{"passage_id": "<ID of the passage, e.g. P7>", "quote": "<one exact sentence from that passage>"}'
    return [system, {"role": "user", "parts": [part("target_evidence", target), part("instruction", ask)]}]
