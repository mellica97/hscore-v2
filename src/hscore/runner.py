"""Scoring one CVE (spec section 6).

  1. Reference reader -> ES; PAD, HL, AS in parallel; HL -> MS.
  2. Code: PAD location rule, ES lookups, ES/MS reason strings, checks C1-C10.
  3. Critic (round 1). Every dimension with a validated finding that disputes it, or with a failed
     check, is re-scored ONCE with the findings attached.
  4. Critic (round 2) on the result. Each remaining dispute goes to the arbitrator, which may only
     keep the label or adopt the critic's recommendation.
  5. Code: MS rule 1 (C3), checks C1-C10 again, then label status, review reasons and the score.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Optional

from . import arbitrator, critic, rules
from .config import Config
from .evidence import Evidence
from .leak_guard import LeakError
from .llm import ItemFailed, LLMClient
from .reference_reader import read_references
from .review import finalize
from .rubric import Rubric
from .schema import DIMS, ASCell, CvssV3, CvssV4, ESCell, EvidenceRef, HLCell, MSCell, PADCell, Record
from .scorers import AGENT, SCHEMAS, reader_table_text, scorer_messages

CELLS = {"PAD": PADCell, "ES": ESCell, "HL": HLCell, "AS": ASCell, "MS": MSCell}
RESCORE_ORDER = ("PAD", "AS", "HL", "ES", "MS")  # HL before MS: MS reads HL's root_unpatchable


@dataclass
class Context:
    cfg: Config
    rubric: Rubric
    fewshot_doc: dict
    run_id: str
    overrides: Optional[list] = None  # reviewer overrides, applied by finalize()
    review: bool = True  # run the critic and the arbitrator


def _pointers(ev: Evidence, look: dict) -> list[str]:
    p = []
    tagged = [r.id for r in ev.references if r.url in set(ev.pointers.nvd_exploit_tagged)]
    if tagged:
        p.append("NVD Exploit tag: " + ", ".join(tagged))
    if ev.cve_record.ssvc_exploitation:
        p.append(f"SSVC: {ev.cve_record.ssvc_exploitation}")
    p += [f"third-party E:{a['E']} ({a['source']})" for a in look["third_party_e"]]
    if ev.pointers.exploitdb:
        p.append("Exploit-DB: " + ", ".join("EDB-" + e["id"] for e in ev.pointers.exploitdb))
    if ev.pointers.github:
        p.append("GitHub: " + ", ".join(g["full_name"] for g in ev.pointers.github))
    return p


def _record_shell(ev: Evidence, client: LLMClient, ctx: Context) -> Record:
    return Record(
        cve=ev.cve, status="ok", run_id=ctx.run_id, model=client.model_key,
        snapshot_id=ev.snapshot_id, snapshot_date=ev.snapshot_date, rubric_version=ctx.rubric.version,
        rubric_sha256=ctx.rubric.sha256, fewshot_sha256=ctx.fewshot_doc["sha256"],
        cvss_v3=CvssV3(**{k: ev.nvd.cvss_v3.get(k) for k in ("version", "base_score", "vector", "band")}),
        cvss_v4=CvssV4(**{k: ev.nvd.cvss_v4.get(k) for k in ("vector", "base_score")}),
        evidence_refs=[EvidenceRef(url=r.url, fetched=r.page.fetched, sha256=r.page.sha256, readable=r.page.readable,
                                   unreadable_reason=r.page.unreadable_reason) for r in ev.references],
        missing_evidence=any(p in ev.problems for p in ("no description", "no readable reference", "not found in NVD")))


def score_cve(ev: Evidence, client: LLMClient, ctx: Context, *, keep: Optional[Record] = None,
              rerun: tuple[str, ...] = DIMS, reader_rows: Optional[list[dict]] = None) -> Record:
    """Score one CVE. With `keep`, only the dimensions in `rerun` are scored again (the Reference
    reader runs again when ES is among them); the other cells are carried over from `keep`.
    `reader_rows` gives the Reference reader's table instead of running the reader (the refresh passes the
    stored rows plus the rows for newly found references, which it has just classified)."""
    cfg = ctx.cfg
    rec = _record_shell(ev, client, ctx)
    if ev.rejected:
        rec.status = "rejected"
        return rec

    look = rules.es_lookup(ev, cfg)
    failures: list[str] = []
    cells: dict[str, dict] = {}
    rows: list[dict] = list(keep.reference_table) if keep is not None else []
    if keep is not None:
        for dim in DIMS:
            if dim not in rerun and getattr(keep, dim).letter:
                cells[dim] = getattr(keep, dim).model_dump()

    def extra_for(dim: str) -> str:
        if dim == "ES":
            return "\n".join([
                "### Lookup facts (from code)",
                "CISA KEV: " + (f"LISTED (added {ev.kev.date_added}) -> ES is at least Active" if look["kev"] else "not listed"),
                "Product vendor's own CVSS E: value: " + ("; ".join(
                    f"v{a['version']} E:{a['E']} set by {a['source']}" for a in look["vendor_e"]) or "none"),
                "Third-party E: values (pointers only): " + ("; ".join(
                    f"v{a['version']} E:{a['E']} set by {a['source']}" for a in look["third_party_e"]) or "none"),
                "Level the lookups alone establish: " + (f"at least {rules.ES_NAME[look['floor']]} ({look['basis']})"
                                                          if look["floor"] else "none"),
                "", reader_table_text(rows)])
        if dim == "MS":
            rl = rules.vendor_rl(ev, cfg)
            return ("### Facts from code\n"
                    f"HL result: root_unpatchable = {str(bool(cells.get('HL', {}).get('root_unpatchable'))).lower()}\n"
                    f"Product vendor's own CVSS RL value (a pointer only): {rl or 'none'}")
        return ""

    def call(dim: str, finding: str = "") -> dict:
        msgs = scorer_messages(dim, ctx.rubric, ctx.fewshot_doc, ev, list_name=cfg.prompt.fewshot_list,
                               excerpt_budget=cfg.prompt.target_excerpt_chars, extra_facts=extra_for(dim),
                               finding=finding)
        return client.call(AGENT[dim], msgs, SCHEMAS[dim], cve=ev.cve)

    def run(dim: str) -> None:
        try:
            cells[dim] = call(dim)
        except (ItemFailed, LeakError) as e:
            failures.append(f"{dim}: {type(e).__name__}: {str(e)[:200]}")

    def es_chain() -> None:
        nonlocal rows
        rows = list(reader_rows) if reader_rows is not None else \
            read_references(client, ctx.rubric, ev, cfg.prompt.reader_excerpt_chars)
        run("ES")

    def hl_ms_chain() -> None:
        if "HL" in rerun:
            run("HL")
        if "MS" not in rerun:
            return
        if "HL" in cells:
            run("MS")
        else:
            failures.append("MS: not scored because HL failed")

    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = ([pool.submit(es_chain)] if "ES" in rerun else []) \
                + [pool.submit(run, d) for d in ("PAD", "AS") if d in rerun] + [pool.submit(hl_ms_chain)]
            for f in futs:
                f.result()
    except LeakError as e:
        failures.append(f"leak guard: {str(e)[:200]}")
    rec.reference_table = rows

    adjustments: list[dict] = [a for a in (keep.rule_adjustments if keep else []) if a.get("dim") not in rerun]

    def post() -> None:
        """The code-written parts of the labels. Safe to repeat."""
        if "PAD" in cells:
            adjustments.extend(rules.apply_pad_location(cells["PAD"], ev))
        if "ES" in cells:
            adjustments.extend(rules.apply_es_lookups(cells["ES"], ev, rows, cfg))
            cells["ES"]["reason"] = rules.assemble_es_reason(cells["ES"])
        if "MS" in cells:
            cells["MS"]["root_unpatchable"] = bool(cells.get("HL", {}).get("root_unpatchable"))
            cells["MS"]["reason"] = rules.assemble_ms_reason(cells["MS"])

    post()
    findings: list[dict] = []
    arbitration: list[dict] = []
    rescored: list[dict] = []
    complete = not failures and all(d in cells for d in DIMS)
    mode = cfg.critic.mode_for(client.model_key)
    rec.critic_mode = mode
    rec.scorer_letters = {d: cells[d]["letter"] for d in DIMS if d in cells}
    terms = cfg.pad_location_terms

    def disputes(round_findings: list[dict]) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for f in round_findings:
            if f["valid"] and f["disputes_label"]:
                out.setdefault(f["dimension"], []).append(f)
        return out

    if ctx.review and complete:
        budget = cfg.prompt.target_excerpt_chars
        # ---- critic, round 1 (+ code: failed checks, PAD location terms)
        checks1 = rules.run_checks(cells, ev, rows, cfg)
        try:
            round1 = critic.review(client, ctx.rubric, ev, cells, rows, 1, budget, look, cfg.pad_location_terms)
        except (ItemFailed, LeakError) as e:
            round1 = []
            rescored.append({"dimension": "-", "round": 1, "note": f"critic round 1 failed: {str(e)[:160]}"})
        code1 = critic.code_findings(checks1, 1)
        loc1 = critic.location_findings(cells, terms, 1)
        findings += round1 + code1 + loc1
        flagged = disputes(round1 + loc1)

        if mode == "advisory":
            for fs in flagged.values():
                for f in fs:
                    f["effect"] = "queued for review (advisory mode)"
        else:
            for f in code1:
                flagged.setdefault(f["dimension"], []).append(f)
            # ---- one re-score per flagged dimension; the scorer checks the finding itself
            for dim in RESCORE_ORDER:
                if dim not in flagged:
                    continue
                before = dict(cells[dim])
                entry = {"dimension": dim, "round": 1, "findings": [f["pattern_id"] for f in flagged[dim]],
                         "letter_before": before["letter"], "letter_after": before["letter"], "assessment": None, "note": ""}
                try:
                    new = call(dim, "\n\n".join(critic.finding_text(f) for f in flagged[dim]))
                    assessment = new.get("finding_assessment")
                    entry["assessment"] = assessment
                    if new["letter"] != before["letter"] and assessment and (
                            assessment.get("decision") == "keep" or not assessment.get("precondition_holds")):
                        entry["note"] = ("the re-score changed the letter although its own assessment says the finding "
                                         "does not apply; first label kept")
                    else:
                        cells[dim] = new
                        if not assessment:
                            entry["note"] = "no finding_assessment returned"
                except (ItemFailed, LeakError) as e:
                    entry["note"] = f"re-score failed, first label kept: {str(e)[:160]}"
                post()
                entry["letter_after"] = cells[dim]["letter"]
                rescored.append(entry)
                changed = entry["letter_after"] != entry["letter_before"]
                for f in flagged[dim]:
                    f["effect"] = (f"re-score changed {dim} {entry['letter_before']} -> {entry['letter_after']}" if changed
                                   else f"re-score kept {dim} {entry['letter_before']}")
                    f["changed_letter"] = changed

            # ---- critic, round 2 (+ the location-term check again); remaining disputes go to the arbitrator
            round2: list[dict] = []
            if flagged:  # if nothing was re-scored, round 1's verdict stands
                try:
                    round2 = critic.review(client, ctx.rubric, ev, cells, rows, 2, budget, look, cfg.pad_location_terms)
                except (ItemFailed, LeakError) as e:
                    rescored.append({"dimension": "-", "round": 2, "note": f"critic round 2 failed: {str(e)[:160]}"})
                round2 += critic.location_findings(cells, terms, 2)
            findings += round2
            seen: set[str] = set()
            for dim, fs in disputes(round2).items():
                f = fs[0]  # one dispute per dimension goes to the arbitrator
                seen.add(dim)
                try:
                    a = arbitrator.arbitrate(client, ctx.rubric, ev, cells, f, budget,
                                             cfg.critic.adopt_requires_confidence)
                except LeakError as e:
                    a = {"dimension": dim, "pattern_id": f["pattern_id"], "decision": "", "confident": False,
                         "resolved": False, "reason": f"leak guard: {str(e)[:160]}", "label_before": cells[dim]["letter"],
                         "label_after": cells[dim]["letter"], "critic_recommended": f["recommended_letter"]}
                arbitration.append(a)
                post()
                a["label_after"] = cells[dim]["letter"]
                f["changed_letter"] = a["label_after"] != a["label_before"]
                f["effect"] = (f"arbitrator adopted: {dim} {a['label_before']} -> {a['label_after']}" if f["changed_letter"]
                               else f"arbitrator {a['decision'] or 'failed'}: {dim} {a['label_after']}"
                               + ("" if a["resolved"] else " (to review)"))
                for other in fs[1:]:
                    other["effect"] = "same dimension already sent to the arbitrator"

    # ---- code: MS rule 1, then the final checks
    if "MS" in cells and "HL" in cells:
        adjustments.extend(rules.enforce_rule1(cells["MS"], cells["HL"]))
        post()

    for dim, cls in CELLS.items():
        if dim in cells:
            fields = {k: v for k, v in cells[dim].items() if k in cls.model_fields}
            fields.pop("label_status", None)
            fields["source"] = "model"
            if dim == "ES":
                fields["capec_context"] = ev.capec_context.get("text", "")
                fields["pointers"] = _pointers(ev, look)
            setattr(rec, dim, cls(**fields))
    rec.rule_adjustments = adjustments
    rec.check_failures = rules.run_checks({d: getattr(rec, d).model_dump() for d in cells}, ev, rows, cfg)
    rec.critic_findings, rec.arbitration, rec.rescored = findings, arbitration, rescored
    rec.final_letters = {d: getattr(rec, d).letter for d in DIMS if getattr(rec, d).letter}
    t = client.temperature_used()
    rec.temperature_used = float(t) if isinstance(t, (int, float)) else t
    rec.temperature_requested = float(cfg.llm.temperature)
    if rec.temperature_used == "default":
        rec.temperature_note = (f"{cfg.models[client.model_key].name} rejects temperature {cfg.llm.temperature:g}; every call "
                                "was sent without a temperature, so the model ran at its default temperature")
    if failures:
        rec.status, rec.failure = "failed", "; ".join(failures)
    return finalize(rec, cfg, ctx.overrides)
