"""Phase 5: PAD location rule (C9), C10, code-written ES/MS reasons, reader quote repair, critic,
arbitrator, label status, review queue (export / import), and the cache warm-up call."""
import copy
import json
import threading
import time

import httpx
import openpyxl
import pytest

from hscore import critic, label_status, review, rules
from hscore.reference_reader import read_references
from hscore.runner import Context, score_cve
from hscore.schema import Record
from hscore.store import Store
from test_rules_runner import GOOD, REPLIES, ROW_6A, FakeClient, checks, make_ev


@pytest.fixture(scope="module")
def doc(cfg):
    from hscore import fewshot
    return fewshot.load(cfg.path("data/fewshot/examples_v2.json"))


# ---- C9: PAD needs a location passage -----------------------------------------------
def test_c9_extended_needs_a_location_passage(cfg):
    assert checks(cfg, PAD={"location_passage_id": ""}) == {("C9", "PAD")}
    assert checks(cfg, PAD={"location_passage_id": "P99"}) == {("C9", "PAD")}
    ev = make_ev()
    assert checks(cfg, ev=ev, PAD={"location_passage_id": "P1"}) == {("C9", "PAD")}  # the quote is from P2, not P1
    assert checks(cfg, PAD={"letter": "S"}) == set()
    assert checks(cfg, PAD={"letter": "T", "location_passage_id": ""}) == set()


def test_pad_without_location_becomes_depth_unknown_transient():
    pad = {**GOOD["PAD"], "location_passage_id": "", "confidence": "High"}
    adj = rules.apply_pad_location(pad, make_ev())
    assert (pad["letter"], pad["depth_unknown"], pad["confidence"]) == ("T", True, "Low")
    assert adj == [{"dim": "PAD", "rule": "location-required", "old": "E", "new": "T",
                    "basis": "no location_passage_id: depth-unknown, computed as Transient"}]
    assert pad["reason"].startswith("[PAD tag: depth-unknown] PAD rules 3 and 4 (set by code)")
    assert rules.apply_pad_location(pad, make_ev()) == []  # idempotent
    ok = dict(GOOD["PAD"])
    assert rules.apply_pad_location(ok, make_ev()) == [] and ok["letter"] == "E"


# ---- C10: new-device fix ------------------------------------------------------------
def test_c10_new_device_fix_forbids_fixed_without_deployed_passage(cfg):
    assert checks(cfg, MS={"new_device_fix": True}) == {("C10", "MS")}
    assert checks(cfg, MS={"new_device_fix": True, "deployed_fix_passage_id": "P2"}) == set()
    assert checks(cfg, MS={"new_device_fix": True, "deployed_fix_passage_id": "P1"}) == {("C10", "MS")}  # quote is in P2
    assert checks(cfg, MS={"new_device_fix": True, "letter": "U", "ms_tag": "declined", "reason": "[MS tag: declined] x"}) == set()


# ---- code-written reasons -------------------------------------------------------------
def test_es_reason_is_assembled_by_code_and_always_passes_c7(cfg):
    es = {"letter": "W", "content_type": "released exploit code | tool", "quote": 'the "exploit.py" file',
          "reference": "R2 https://github.com/a/b -> x", "rationale": "source 3a"}
    r = rules.assemble_es_reason(es)
    assert r == "ES: released exploit code / tool | \"the 'exploit.py' file\" | R2 https://github.com/a/b to x -> Weaponized source 3a"
    assert rules._ES_REASON.match(r)
    t = rules.assemble_es_reason({"letter": "T", "content_type": "", "quote": "", "reference": "", "rationale": "no CVE-specific source"})
    assert t == 'ES: none | "no CVE-specific source" | none -> Theoretical'


def test_ms_prefix_is_written_by_code(cfg):
    ms = {"ms_tag": "vendor-mitigation", "reason": "[MS tag: declined] [old] MS rule 4 -> Mitigated.", "root_unpatchable": True}
    assert rules.assemble_ms_reason(ms) == "[MS tag: vendor-mitigation] [root-unpatchable] MS rule 4 -> Mitigated."
    ms["reason"] = rules.assemble_ms_reason(ms)
    assert rules.assemble_ms_reason(ms) == ms["reason"]  # idempotent
    assert ("C7", "MS") not in checks(cfg, MS={"reason": rules.assemble_ms_reason(GOOD["MS"])})


def test_enforce_rule1(cfg):
    ms, hl = dict(GOOD["MS"]), {**GOOD["HL"], "root_unpatchable": True}
    adj = rules.enforce_rule1(ms, hl)
    assert (ms["letter"], ms["ms_tag"]) == ("U", "unknown") and adj[0]["rule"] == "rule1"
    ok = {**GOOD["MS"], "quote": "ACME will replace affected units under a recall programme."}
    assert rules.enforce_rule1(ok, hl) == [] and ok["letter"] == "F"
    assert rules.enforce_rule1(dict(GOOD["MS"]), GOOD["HL"]) == []


# ---- Reference reader: one repair prompt for a failed quote --------------------------
def test_reader_quote_repair(rubric):
    bad = {**REPLIES["reference_reader"], "quote": "we fully pwned it"}
    client = FakeClient({**REPLIES, "reference_reader": bad})
    rows = read_references(client, rubric, make_ev())
    assert client.calls == ["reference_reader", "reference_reader_quote_repair"]
    assert rows[0]["quote_verified"] and rows[0]["quote_repaired"] and rows[0]["quote"].startswith("After boot")
    shown = client.messages[1][1][1]["parts"][0]["text"]
    assert "<<<TARGET P2\n" in shown and "we fully pwned it" in shown and "<<<TARGET P3" not in shown  # only that passage
    still_bad = FakeClient({**REPLIES, "reference_reader": bad,
                            "reference_reader_quote_repair": {"passage_id": "P2", "quote": "also not there"}})
    rows = read_references(still_bad, rubric, make_ev())
    assert rows[0]["quote_verified"] is False and rows[0]["category"] == rules.CAT_6A  # kept, but cannot support a level
    good = FakeClient(REPLIES)
    read_references(good, rubric, make_ev())
    assert "reference_reader_quote_repair" not in good.calls


# ---- critic -----------------------------------------------------------------------------
K2 = {"pattern_id": "K2", "dimension": "PAD", "passage_id": "P2", "quote": "attached wires to the UART pads",
      "recommended_letter": "T", "explanation": "PAD rule 4."}
K1 = {"pattern_id": "K1", "dimension": "HL", "passage_id": "P2", "quote": "UART pads on the mainboard",
      "recommended_letter": "H", "explanation": "HL one-way rule."}


def test_critic_findings_are_validated_by_code(cfg):
    cells = copy.deepcopy(GOOD)
    out = critic.validate([
        K2,
        {**K2, "pattern_id": "P9"},                         # not a listed pattern
        {**K2, "dimension": "HL"},                           # K2 concerns PAD
        {**K2, "recommended_letter": "X"},                   # not a PAD letter
        {**K2, "quote": "wires were soldered to pads"},      # not word for word
        {**K2, "passage_id": "P1"},                          # right text, wrong passage
        {"pattern_id": "C2", "dimension": "MS", "passage_id": "P2", "quote": "Fixed in firmware 2.0.1",
         "recommended_letter": "U", "recommended_tag": "direct"},  # tag does not belong to U
        {"pattern_id": "K1", "dimension": "HL", "passage_id": "P2", "quote": "UART pads on the mainboard",
         "recommended_letter": "F"},                         # valid, but agrees with the label
    ], cells, make_ev())
    assert [f["valid"] for f in out] == [True, False, False, False, False, False, False, True]
    assert [f["disputes_label"] for f in out] == [True] + [False] * 7
    assert "not in the fixed list" in out[1]["discard_reason"] and "concerns PAD" in out[2]["discard_reason"]
    assert "not word for word" in out[4]["discard_reason"] and "does not belong" in out[6]["discard_reason"]


def test_critic_prompt_lists_the_fixed_patterns_and_all_five_sections(cfg, rubric, guard):
    m = critic.critic_messages(rubric, make_ev(), copy.deepcopy(GOOD), [ROW_6A])
    system = "\n".join(p["text"] for p in m[0]["parts"])
    for pid in ("C1", "C2", "C3", "C4", "C5", "C6", "K1", "K2", "K3", "K4"):
        assert f"- {pid} (" in system
    for d in ("PAD", "ES", "HL", "AS", "MS"):
        assert rubric.dimension(d) in system
    assert "##### THE LABELS TO CHECK #####" in m[1]["parts"][0]["text"]
    guard.process(m, target_cve="CVE-2099-0001")


# ---- the full Phase 5 flow in the runner ------------------------------------------------
def test_flagged_dimension_is_rescored_once_then_arbitrated(cfg, rubric, doc):
    replies = {**REPLIES,
               "critic": [{"findings": [K1]}, {"findings": [K1]}],
               "hl_scorer": [REPLIES["hl_scorer"], REPLIES["hl_scorer"]],  # the re-score keeps F
               "arbitrator": {"decision": "adopt", "confident": True, "reason": "HL rule 1."}}
    client = FakeClient(replies)
    rec = score_cve(make_ev(), client, Context(cfg, rubric, doc, "run-x"))
    assert client.calls.count("hl_scorer") == 2 and client.calls.count("critic") == 2 and client.calls.count("arbitrator") == 1
    rescore_prompt = [m for a, m in client.messages if a == "hl_scorer"][1][1]["parts"]
    assert any("A finding was raised about your previous answer" in p["text"] and "Pattern K1" in p["text"] for p in rescore_prompt)
    assert any('"finding_assessment"' in p["text"] and "Do not change an answer only because" in p["text"] for p in rescore_prompt)
    r = rec.rescored[0]
    assert (r["dimension"], r["findings"], r["letter_before"], r["letter_after"]) == ("HL", ["K1"], "F", "F")
    assert rec.scorer_letters["HL"] == "F" and rec.final_letters["HL"] == "H"
    k1 = [f for f in rec.critic_findings if f["pattern_id"] == "K1"]
    assert k1[0]["effect"] == "re-score kept HL F" and k1[0]["changed_letter"] is False
    assert k1[1]["effect"] == "arbitrator adopted: HL F -> H" and k1[1]["changed_letter"] is True
    a = rec.arbitration[0]
    assert (a["decision"], a["label_before"], a["label_after"], a["resolved"]) == ("adopt", "F", "H", True)
    assert rec.HL.letter == "H" and rec.HL.label_status == "verified"
    assert rec.check_failures == [] and rec.status == "ok" and rec.hscore == 4.8
    assert [f["round"] for f in rec.critic_findings] == [1, 2]


def test_arbitrator_cannot_pick_a_third_letter(cfg, rubric, doc):
    from hscore.arbitrator import ArbiterOut
    assert set(ArbiterOut.model_fields) == {"decision", "confident", "reason"}  # no letter field at all
    replies = {**REPLIES, "critic": [{"findings": [K1]}, {"findings": [K1]}],
               "arbitrator": {"decision": "keep", "confident": False, "reason": "unclear", "letter": "V"}}
    rec = score_cve(make_ev(), FakeClient(replies), Context(cfg, rubric, doc, "run-x"))
    assert rec.HL.letter == "F" and rec.arbitration[0]["resolved"] is False
    assert "HL:unresolved-dispute" in rec.review_reasons and rec.status == "review"


def test_code_check_failure_triggers_one_rescore(cfg, rubric, doc):
    bad_quote = {**REPLIES["hl_scorer"], "quote": "a quote that is nowhere"}
    replies = {**REPLIES, "hl_scorer": [bad_quote, bad_quote], "critic": {"findings": []}}
    client = FakeClient(replies)
    rec = score_cve(make_ev(), client, Context(cfg, rubric, doc, "run-x"))
    assert client.calls.count("hl_scorer") == 2 and client.calls.count("critic") == 2  # re-score, then round 2
    assert rec.rescored[0]["findings"] == ["C8"] and ("C8", "HL") in {(f["check"], f["dim"]) for f in rec.check_failures}
    assert rec.status == "review" and "HL:invalid-label" in rec.review_reasons
    assert rec.hscore is None and rec.vector is None  # an invalid label gets no composite score


def test_failed_critic_call_is_recorded_not_fatal(cfg, rubric, doc):
    rec = score_cve(make_ev(), FakeClient(REPLIES, fail={"critic"}), Context(cfg, rubric, doc, "run-x"))
    assert rec.status == "ok" and "critic round 1 failed" in rec.rescored[0]["note"]


# ---- label status ---------------------------------------------------------------------------
def test_label_status_rules():
    rec = Record.model_validate({"cve": "CVE-2099-0001", "status": "ok", **{d: {"letter": l} for d, l in
                                 {"PAD": "T", "ES": "W", "HL": "F", "AS": "I", "MS": "U"}.items()}})
    rec.PAD.depth_unknown, rec.ES.w_vendor_asserted, rec.MS.ms_tag, rec.AS.as_unknown = True, True, "no-response", True
    label_status.apply_label_status(rec)
    assert (rec.PAD.label_status, rec.ES.label_status, rec.HL.label_status, rec.AS.label_status, rec.MS.label_status) == \
           ("computed-default", "unconfirmed", "verified", "computed-default", "unconfirmed")
    rec.MS.ms_tag = "unknown"
    assert label_status.cell_status("MS", rec.MS, []) == "computed-default"
    rec.ES.w_vendor_asserted, rec.ES.source_unread = False, True
    assert label_status.cell_status("ES", rec.ES, [{"category": "source-unread"}]) == "unconfirmed"
    assert label_status.cell_status("ES", rec.ES, [{"category": rules.CAT_6A}]) == "verified"  # nothing was unread
    rec.PAD.source = "review"
    assert label_status.cell_status("PAD", rec.PAD, []) == "verified"


# ---- review queue: export / import round trip ------------------------------------------------
def _scored(cfg, rubric, doc, **replies):
    return score_cve(make_ev(), FakeClient({**REPLIES, **replies}), Context(cfg, rubric, doc, "run-x"))


def test_review_round_trip(cfg, rubric, doc, tmp_path):
    rec = _scored(cfg, rubric, doc, critic=[{"findings": [K1]}, {"findings": [K1]}],
                  arbitrator={"decision": "keep", "confident": False, "reason": "unclear"})
    assert rec.status == "review" and rec.review_reasons == ["HL:unresolved-dispute"]
    store = Store(tmp_path / "state")
    store.save(rec, event="scored")
    path = tmp_path / "queue.xlsx"
    ev = make_ev()
    assert review.export_queue([rec], {rec.cve: ev}, path) == 1
    wb = openpyxl.load_workbook(path)
    ws = wb["Review queue"]
    header = [c.value for c in ws[1]]
    row = {h: ws.cell(2, i + 1).value for i, h in enumerate(header)}
    assert (row["cve"], row["dimension"], row["reason_code"], row["current_letter"]) == ("CVE-2099-0001", "HL", "unresolved-dispute", "F")
    assert "K1" in row["critic_findings"] and "[P2] https://acme.example/adv" in row["evidence_passages"]
    for col, val in (("decision_letter", "H"), ("decision_reason", "A silicon property, not a code bug."), ("reviewer", "Tester")):
        ws.cell(2, header.index(col) + 1, val)
    wb.save(path)

    known = {(rec.cve, rec.model): rec}
    entries = review.read_decisions(path, known)
    assert entries[0] | {"date": ""} == {"cve": "CVE-2099-0001", "model": "fake-model", "dimension": "HL", "letter": "H",
                                         "tag": "", "reason": "A silicon property, not a code bug.", "reviewer": "Tester", "date": ""}
    review.append_overrides(entries, tmp_path / "state" / "overrides.jsonl")
    overrides = review.load_overrides(tmp_path / "state" / "overrides.jsonl")
    after = review.finalize(store.load("fake-model", rec.cve), cfg, overrides)
    assert after.HL.letter == "H" and after.HL.source == "review" and after.HL.label_status == "verified"
    assert after.status == "ok" and after.review_reasons == [] and after.hscore == 4.8
    assert after.vector == "H-SCORE:4.8/PAD:E/ES:D/HL:H/AS:I/MS:F"

    # a later run never overwrites an override
    rerun = score_cve(make_ev(), FakeClient(REPLIES), Context(cfg, rubric, doc, "run-y", overrides=overrides))
    assert rerun.HL.letter == "H" and rerun.HL.source == "review"


def test_review_import_validation(cfg, rubric, doc, tmp_path):
    rec = _scored(cfg, rubric, doc, critic=[{"findings": [K1]}, {"findings": [K1]}],
                  arbitrator={"decision": "keep", "confident": False, "reason": "unclear"})
    path = tmp_path / "q.xlsx"
    review.export_queue([rec], {rec.cve: make_ev()}, path)

    def fill(**vals):
        wb = openpyxl.load_workbook(path)
        ws = wb["Review queue"]
        header = [c.value for c in ws[1]]
        for k, v in vals.items():
            ws.cell(2, header.index(k) + 1, v)
        wb.save(tmp_path / "f.xlsx")
        return tmp_path / "f.xlsx"
    known = {(rec.cve, rec.model): rec}
    with pytest.raises(review.ReviewError, match="not a valid HL letter"):
        review.read_decisions(fill(decision_letter="W", decision_reason="x", reviewer="y"), known)
    with pytest.raises(review.ReviewError, match="reviewer are required"):
        review.read_decisions(fill(decision_letter="H", decision_reason="x"), known)
    with pytest.raises(review.ReviewError, match="no stored result"):
        review.read_decisions(fill(decision_letter="H", decision_reason="x", reviewer="y", model="other"), known)
    with pytest.raises(review.ReviewError, match="needs a decision_tag"):
        review.read_decisions(fill(dimension="MS", decision_letter="U", decision_reason="x", reviewer="y"), known)
    with pytest.raises(review.ReviewError, match="does not belong"):
        review.read_decisions(fill(dimension="MS", decision_letter="U", decision_tag="direct", decision_reason="x", reviewer="y"), known)
    ok = review.read_decisions(fill(decision_letter="H", decision_reason="x", reviewer="y", model="all"), known)
    assert ok[0]["model"] == "all"
    assert review.read_decisions(path, known) == []  # nothing filled in: nothing imported


def test_missing_evidence_is_queued(cfg, rubric, doc):
    ev = make_ev()
    ev.problems = ["no readable reference"]
    rec = score_cve(ev, FakeClient(REPLIES), Context(cfg, rubric, doc, "run-x"))
    assert rec.missing_evidence and rec.status == "review"
    assert {r.split(":")[1] for r in rec.review_reasons} == {"missing-evidence"}


# ---- the first call per fixed prefix is sent alone --------------------------------------------
def test_first_call_per_prefix_runs_alone(cfg, tmp_path, monkeypatch):
    from hscore.leak_guard import LeakGuard
    from hscore.llm import LLMClient
    from pydantic import BaseModel
    monkeypatch.setenv("LLM_API_KEY", "sk-test-0123456789")
    monkeypatch.setenv("LLM_BASE_URL", "https://fake.invalid/v1")
    starts, lock = [], threading.Lock()

    def handler(request):
        body = json.loads(request.content)
        with lock:
            starts.append((time.monotonic(), body["messages"][0]["content"][:12]))
        time.sleep(0.3)
        return httpx.Response(200, json={"id": "x", "object": "chat.completion", "created": 0, "model": "m",
                                         "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": '{"ok": true}'}}],
                                         "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12}})

    class Ok(BaseModel):
        ok: bool
    fast = cfg.model_copy(deep=True)
    fast.llm.requests_per_minute, fast.llm.concurrency = 1e9, 4
    client = LLMClient(fast, "gpt-luna", "r", tmp_path, LeakGuard(set()),
                       http_client=httpx.Client(transport=httpx.MockTransport(handler)), sleep=lambda s: None)
    msgs = lambda p: [{"role": "system", "content": p}, {"role": "user", "content": "go"}]  # noqa: E731
    threads = [threading.Thread(target=client.call, args=("a", msgs("PREFIX-AAAAA"), Ok)) for _ in range(3)] + \
              [threading.Thread(target=client.call, args=("b", msgs("PREFIX-BBBBB"), Ok)) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for prefix in ("PREFIX-AAAAA", "PREFIX-BBBBB"):
        times = sorted(t for t, p in starts if p == prefix)
        assert all(t - times[0] >= 0.25 for t in times[1:])  # the others started only after the first had finished
    logged = [json.loads(l) for l in (tmp_path / "calls.jsonl").read_text().splitlines()]
    assert len({e["prefix_sha256"] for e in logged if e["agent"] == "a"}) == 1 and all("temperature_used" in e for e in logged)


# ---- validation hook: reference cells that rely on a non-NVD source ------------------------------
def test_reference_source_flags():
    from hscore.reference_sheet import RefCVE, RefLabel
    from hscore.validation_hooks import cited_sources, flag_cell
    nvd = ["https://www.usenix.org/system/files/woot20-paper.pdf", "https://gist.github.com/someone/ea6adcd6d1eca356",
           "https://github.com/axi0mX/alloc8"]
    lab = lambda d, letter, reason: RefLabel(d, letter, "", reason, "verified")  # noqa: E731
    ref = RefCVE("CVE-2099-0001", "tuning", {}, {
        "PAD": lab("PAD", "T", "PAD rule 3 -> Transient. Firmware 7.2.2.0 and boot.img are not domains."),
        "ES": lab("ES", "W", 'ES: released exploit code | "code is available" | arxiv.org/pdf/2008.09710 -> Weaponized (3a).'),
        "HL": lab("HL", "F", "HL rule 2: per the gist ea6adcd6 (read 2026-11-10) -> Firmware."),
        "AS": lab("AS", "I", "AS rule 4: github.com/axi0mX/alloc8 targets one model -> Isolated."),
        "MS": lab("MS", "U", "[MS tag: unknown] MS rule 5."),
    }, 5.0)
    assert [s["text"] for s in cited_sources(ref.labels["PAD"].reason)] == []
    rows = {d: flag_cell(ref, d, nvd) for d in ("PAD", "ES", "HL", "AS", "MS")}
    assert rows["ES"]["flag"] == "non-nvd-source" and rows["ES"]["note"] == "reference relies on non-NVD source"
    assert rows["ES"]["unmatched"] == "arxiv.org/pdf/2008.09710"
    assert rows["HL"]["flag"] == "none" and rows["AS"]["flag"] == "none" and rows["PAD"]["flag"] == "none"
    named = RefCVE("CVE-2099-0002", "eval", {}, {**ref.labels, "ES": lab(
        "ES", "D", 'ES: demonstration on the named product | the advisory credits a researcher who published it | -> Demonstrated')}, 5.0)
    assert flag_cell(named, "ES", nvd)["flag"] == "needs-check"
    kev = RefCVE("CVE-2099-0003", "eval", {}, {**ref.labels, "ES": lab("ES", "A", 'ES: CISA KEV listing | "x" | CISA KEV -> Active')}, 5.0)
    assert flag_cell(kev, "ES", nvd)["flag"] == "none"


def test_findings_must_go_the_way_their_pattern_says():
    cells = copy.deepcopy(GOOD)
    pad_t = {**cells, "PAD": {**cells["PAD"], "letter": "T", "location_passage_id": "", "depth_unknown": True}}
    up = critic.validate([{**K2, "recommended_letter": "E"}], pad_t, make_ev())[0]
    assert not up["valid"] and "can only recommend T" in up["discard_reason"]   # K2 never raises PAD
    es_w = {**cells, "ES": {**cells["ES"], "letter": "W"}}
    c4 = {"pattern_id": "C4", "dimension": "ES", "passage_id": "P2", "quote": "we obtained a root shell on the device"}
    assert critic.validate([{**c4, "recommended_letter": "D"}], es_w, make_ev())[0]["valid"]
    assert not critic.validate([{**c4, "recommended_letter": "A"}], es_w, make_ev())[0]["valid"]  # C4 only lowers ES
    k3 = {"pattern_id": "K3", "dimension": "AS", "passage_id": "P2", "quote": "ACME X1000 advisory", "recommended_letter": "I"}
    assert "can only recommend A" in critic.validate([k3], cells, make_ev())[0]["discard_reason"]


def test_c8_tolerates_typographic_marks_and_pdf_line_hyphens_only():
    hay = rules.norm_ws("the dependency on Infineon\u2019s library was removed. By opening the packages, called de-\ncapping, the dies are exposed.")
    assert rules.quote_in("the dependency on Infineon's library was removed.", hay)        # ’ typed as '
    assert rules.quote_in("called decapping, the dies are exposed", hay)                   # line-break hyphen joined
    assert rules.quote_in("called de-capping, the dies are exposed", hay)                  # or kept
    assert not rules.quote_in("called capping, the dies are exposed", hay)                 # but a dropped word fails
    assert not rules.quote_in("the dependency on Infineon library was removed.", hay)
    assert not rules.quote_in("By opening the packages, the dies are exposed.", hay)       # skipping text fails


# ---- critic fixes: preconditions, K2 / K5 text, location terms, re-score assessment, advisory mode ----------
def test_premise_checks_discard_findings_whose_precondition_does_not_hold():
    cells = copy.deepcopy(GOOD)  # PAD E, ES D, AS I, MS F (direct)
    q = {"passage_id": "P2", "quote": "we obtained a root shell on the device"}
    c3 = {**q, "pattern_id": "C3", "dimension": "MS", "recommended_letter": "U"}
    m_cells = {**cells, "MS": {**cells["MS"], "letter": "M", "ms_tag": "vendor-mitigation"}}
    out = critic.validate([c3], m_cells, make_ev(), [ROW_6A], {})
    assert not out[0]["valid"] and "C3 applies only when MS is Fixed" in out[0]["discard_reason"]
    assert critic.validate([c3], cells, make_ev(), [ROW_6A], {})[0]["valid"]                      # MS = F: applies
    c5 = {**q, "pattern_id": "C5", "dimension": "ES", "recommended_letter": "T"}
    w_cells = {**cells, "ES": {**cells["ES"], "letter": "W"}}
    assert "C5 applies only when ES is Demonstrated" in critic.validate([{**c5, "recommended_letter": "D"}], w_cells, make_ev())[0]["discard_reason"]
    c4 = {**q, "pattern_id": "C4", "dimension": "ES", "recommended_letter": "D"}
    row_3a = {**ROW_6A, "category": rules.CAT_3A}
    out = critic.validate([c4], w_cells, make_ev(), [row_3a], {})
    assert not out[0]["valid"] and "released exploit code or tool (3a)" in out[0]["discard_reason"]
    assert critic.validate([c4], w_cells, make_ev(), [{**row_3a, "quote_verified": False}], {})[0]["valid"]  # unverified row
    a_cells = {**cells, "ES": {**cells["ES"], "letter": "A"}}
    assert "KEV" in critic.validate([{**c4, "recommended_letter": "W"}], a_cells, make_ev(), [], {"kev": True})[0]["discard_reason"]
    c6 = {"pattern_id": "C6", "dimension": "AS", "passage_id": "P2", "quote": "ACME X1000 advisory", "recommended_letter": "I"}
    p_cells = {**cells, "AS": {**cells["AS"], "letter": "P"}}
    assert "C6 applies only when AS is Architectural" in critic.validate([c6], p_cells, make_ev())[0]["discard_reason"]


def test_k2_names_the_active_action_exception_and_k5_exists():
    assert "an active action against the chip itself" in critic.PATTERNS["K2"][1] and "bonding wires" in critic.PATTERNS["K2"][1]
    assert critic.PATTERNS["K5"][0] == "MS" and "operational or generic advice" in critic.PATTERNS["K5"][1]
    cells = copy.deepcopy(GOOD)
    m_cells = {**cells, "MS": {**cells["MS"], "letter": "M", "ms_tag": "vendor-mitigation"}}
    k5 = {"pattern_id": "K5", "dimension": "MS", "passage_id": "P2", "quote": "Fixed in firmware 2.0.1 for all models."}
    assert critic.validate([{**k5, "recommended_letter": "U", "recommended_tag": "advice-only"}], m_cells, make_ev())[0]["valid"]
    assert "can only recommend U" in critic.validate([{**k5, "recommended_letter": "F"}], m_cells, make_ev())[0]["discard_reason"]
    assert "K5 applies only when MS is Mitigated" in critic.validate([{**k5, "recommended_letter": "U"}], cells, make_ev())[0]["discard_reason"]


def test_location_terms(cfg):
    terms = cfg.pad_location_terms
    for text in ("attached wires to the UART pads on the mainboard", "after opening the case", "we desoldered the flash",
                 "via a power glitch on its supply", "fault injection into inter-IC bonding wires", "decapping the package"):
        assert critic.has_location_term(text, terms), text
    for text in ("An attacker with physical access to the device can use an alternative operating system",
                 "Access to the bootloader console (e.g., via UART)", "via a side-channel attack, because of an observable timing discrepancy",
                 "Showcase of the opener", "we obtained a root shell", "the internal UART debugging console"):
        assert not critic.has_location_term(text, terms), text
    cells = copy.deepcopy(GOOD)
    assert critic.location_findings(cells, terms, 1) == []
    bad = {**cells, "PAD": {**cells["PAD"], "quote": "A physically proximate attacker can get a root shell on ACME X1000."}}
    f = critic.location_findings(bad, terms, 1)[0]
    assert (f["pattern_id"], f["source"], f["recommended_letter"], f["valid"], f["disputes_label"]) == ("K2", "code-location-terms", "T", True, True)
    assert critic.location_findings({**bad, "PAD": {**bad["PAD"], "letter": "T"}}, terms, 1) == []


def test_location_term_finding_is_rescored_and_logged(cfg, rubric, doc):
    desc = "A physically proximate attacker can get a root shell on ACME X1000."
    no_place = {**REPLIES["pad_scorer"], "location_passage_id": "P1", "passage_id": "P1", "quote": desc}
    fixed = {**no_place, "letter": "T", "location_passage_id": "", "depth_unknown": True,
             "finding_assessment": {"precondition_holds": True, "quote_shows_it": True, "decision": "change", "why": "rule 3"}}
    client = FakeClient({**REPLIES, "pad_scorer": [no_place, fixed]})
    rec = score_cve(make_ev(), client, Context(cfg, rubric, doc, "run-x"))
    loc = [f for f in rec.critic_findings if f["source"] == "code-location-terms"]
    assert len(loc) == 1 and loc[0]["effect"] == "re-score changed PAD E -> T" and loc[0]["changed_letter"]
    assert rec.scorer_letters["PAD"] == "E" and rec.final_letters["PAD"] == "T" and rec.PAD.depth_unknown


def test_rescore_that_contradicts_its_own_assessment_is_reverted(cfg, rubric, doc):
    flip = {**REPLIES["hl_scorer"], "letter": "V",
            "finding_assessment": {"precondition_holds": False, "quote_shows_it": False, "decision": "keep", "why": "x"}}
    replies = {**REPLIES, "critic": [{"findings": [K1]}, {"findings": []}], "hl_scorer": [REPLIES["hl_scorer"], flip]}
    rec = score_cve(make_ev(), FakeClient(replies), Context(cfg, rubric, doc, "run-x"))
    assert rec.HL.letter == "F" and "first label kept" in rec.rescored[0]["note"]
    assert rec.rescored[0]["assessment"]["decision"] == "keep"


def test_advisory_mode_changes_no_letter_and_queues_findings(cfg, rubric, doc):
    adv = cfg.model_copy(deep=True)
    adv.critic.per_model = {"fake-model": "advisory"}
    replies = {**REPLIES, "critic": {"findings": [K1]}}
    client = FakeClient(replies)
    rec = score_cve(make_ev(), client, Context(adv, rubric, doc, "run-x"))
    assert rec.critic_mode == "advisory" and client.calls.count("hl_scorer") == 1 and client.calls.count("critic") == 1
    assert "arbitrator" not in client.calls and rec.rescored == [] and rec.arbitration == []
    assert rec.final_letters == rec.scorer_letters and rec.HL.letter == "F"
    assert rec.critic_findings[0]["effect"] == "queued for review (advisory mode)"
    assert rec.status == "review" and rec.review_reasons == ["HL:critic-finding"] and rec.hscore == 4.0
    assert cfg.critic.mode_for("fake-model") == "rescore"  # the default is unchanged


# ---- the NVD affected-products list is a quotable passage ----------------------------------------------
def test_affected_products_passage(cfg):
    from hscore.prompts import format_evidence, passage_map
    ev = make_ev(products=["gigadevice:gd32f130x4_firmware", "gigadevice:gd32f130x6_firmware"])
    pm = passage_map(ev)
    assert pm["P2"].label == "NVD CPE affected products (record data)"
    assert pm["P2"].text == "gigadevice:gd32f130x4_firmware; gigadevice:gd32f130x6_firmware"  # NVD's exact strings
    assert pm["P3"].ref_id == "R1"  # the reference passages follow
    text = format_evidence(ev)
    assert "<<<TARGET P2\ngigadevice:gd32f130x4_firmware; gigadevice:gd32f130x6_firmware\nTARGET P2>>>" in text
    cells = copy.deepcopy(GOOD)
    for d in ("PAD", "ES", "HL", "MS"):
        cells[d]["passage_id"] = "P3"
    cells["PAD"]["location_passage_id"] = "P3"
    cells["AS"] = {**cells["AS"], "letter": "A", "as_evidence": "catalog part", "passage_id": "P2",
                   "quote": "gigadevice:gd32f130x4_firmware"}
    assert rules.run_checks(cells, ev, [ROW_6A], cfg) == []


def test_named_source_flag():
    from hscore.reference_sheet import RefCVE, RefLabel
    from hscore.validation_hooks import flag_cell
    lab = lambda d, letter, reason, quote="": RefLabel(d, letter, quote, reason, "verified")  # noqa: E731
    base = {d: lab(d, "T", "x") for d in ("PAD", "ES", "HL", "AS", "MS")}
    ref = RefCVE("CVE-2099-0001", "tuning", {}, {**base, "PAD": lab(
        "PAD", "E", "PAD rule 2: the debug port is on the PCB -> Extended.",
        'Black Hat USA 2020 white paper 4.5: "the debug port of the chip"')}, 5.0)
    named = {"Black Hat": "blackhat.com", "USENIX": "usenix.org"}
    row = flag_cell(ref, "PAD", ["https://skygo.360.cn/report.pdf"], named)
    assert row["flag"] == "non-nvd-source" and row["unmatched"] == "Black Hat (blackhat.com)"
    assert flag_cell(ref, "PAD", ["https://i.blackhat.com/USA-20/wp.pdf"], named)["flag"] == "none"  # an NVD reference


def test_c6_and_k2_preconditions(cfg):
    cells = copy.deepcopy(GOOD)
    a_cells = {**cells, "AS": {**cells["AS"], "letter": "A", "as_evidence": "catalog part"}}
    c6 = {"pattern_id": "C6", "dimension": "AS", "passage_id": "P2", "quote": "ACME X1000 advisory", "recommended_letter": "I"}
    assert "names its evidence (catalog part)" in critic.validate([c6], a_cells, make_ev())[0]["discard_reason"]
    none_cells = {**cells, "AS": {**cells["AS"], "letter": "A", "as_evidence": "none"}}
    assert critic.validate([c6], none_cells, make_ev())[0]["valid"]
    terms = cfg.pad_location_terms
    out = critic.validate([K2], cells, make_ev(), [], {}, terms)  # the PAD quote says "attached wires to the UART pads"
    assert not out[0]["valid"] and "states a physical action or place" in out[0]["discard_reason"]
    vague = {**cells, "PAD": {**cells["PAD"], "quote": "After boot we obtained a root shell on the device."}}
    assert critic.validate([K2], vague, make_ev(), [], {}, terms)[0]["valid"]


def test_only_a_confident_arbitrator_decision_changes_a_letter(cfg, rubric, doc):
    base = {**REPLIES, "critic": [{"findings": [K1]}, {"findings": [K1]}]}
    unsure = score_cve(make_ev(), FakeClient({**base, "arbitrator": {"decision": "adopt", "confident": False, "reason": "maybe"}}),
                       Context(cfg, rubric, doc, "run-x"))
    a = unsure.arbitration[0]
    assert unsure.HL.letter == "F" and a["applied"] is False and a["resolved"] is False and "label kept" in a["reason"]
    assert "HL:unresolved-dispute" in unsure.review_reasons
    sure = score_cve(make_ev(), FakeClient({**base, "arbitrator": {"decision": "adopt", "confident": True, "reason": "yes"}}),
                     Context(cfg, rubric, doc, "run-x"))
    assert sure.HL.letter == "H" and sure.arbitration[0]["applied"] is True
    loose = cfg.model_copy(deep=True)
    loose.critic.adopt_requires_confidence = False
    old = score_cve(make_ev(), FakeClient({**base, "arbitrator": {"decision": "adopt", "confident": False, "reason": "maybe"}}),
                    Context(loose, rubric, doc, "run-x"))
    assert old.HL.letter == "H"  # the previous behaviour, when switched off


def test_temperature_is_recorded_on_every_result(cfg, rubric, doc):
    class Luna(FakeClient):
        model_key = "gpt-luna"
        def temperature_used(self):
            return "default"
    rec = score_cve(make_ev(), Luna(REPLIES), Context(cfg, rubric, doc, "run-x"))
    assert rec.temperature_used == "default" and rec.temperature_requested == 0.0
    assert rec.temperature_note.startswith("ai2s-external-gpt-5.6-luna rejects temperature 0") and "default temperature" in rec.temperature_note
