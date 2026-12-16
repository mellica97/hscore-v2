"""Phase 4: deterministic lookups, checks C1-C8, prompts, Reference reader and runner (fake LLM, no network)."""
import copy
import json

import pytest

from hscore import fewshot, rules
from hscore.evidence import CvssEntry, Evidence, Excerpt, Kev, NvdFacts, Page, Reference
from hscore.leak_guard import STRICT_KINDS
from hscore.llm import ItemFailed
from hscore.reference_reader import read_references
from hscore.runner import Context, score_cve
from hscore.scorers import SCHEMAS, reader_messages, scorer_messages

ADV = ("ACME X1000 advisory. We opened the case and attached wires to the UART pads on the mainboard. "
       "After boot we obtained a root shell on the device. Fixed in firmware 2.0.1 for all models.")


def make_ev(cve="CVE-2099-0001", kev=False, cvss=None, unreadable=False, products=()):
    ok = Page(url="https://acme.example/adv", readable=True, fetched="2099-01-01T00:00:00Z", sha256="a" * 64, text_sha256="t1")
    dup = Page(url="https://mirror.example/adv", readable=True, fetched="2099-01-01T00:00:00Z", sha256="a" * 64, text_sha256="t1")
    bad = Page(url="https://gone.example/x", readable=False, unreadable_reason="404", fetched="2099-01-01T00:00:00Z")
    ex = [Excerpt(id="R1.1", kind="full-text", start=0, end=len(ADV), text=ADV)]
    refs = [Reference(id="R1", url=ok.url, origin="nvd", nvd_tags=["Exploit"], page=ok, excerpts=ex),
            Reference(id="R2", url=dup.url, origin="nvd", page=dup, excerpts=[e.model_copy(update={"id": "R2.1"}) for e in ex]),
            Reference(id="R3", url=bad.url, origin="nvd", page=bad)]
    ev = Evidence(cve=cve, snapshot_id="S-test", snapshot_date="2099-01-01",
                  nvd=NvdFacts(description="A physically proximate attacker can get a root shell on ACME X1000.",
                               vuln_status="Analyzed", source_identifier="psirt@acme.example", cvss=cvss or [],
                               cvss_v3={"version": "3.1", "base_score": 6.8, "band": "Medium", "vector": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                               products=list(products)),
                  kev=Kev(listed=kev, date_added="2099-02-02" if kev else None, catalog_version="2099.01.01"),
                  references=refs if not unreadable else refs[2:],
                  capec_context={"text": "CAPEC: High (CWE-1191 direct: High)"})
    ev.pointers.nvd_exploit_tagged = [ok.url]
    ev.evidence_sha256 = ev.compute_hash()
    return ev


def vec(e, source="psirt@acme.example", kind="cna", version="3.1"):
    v = f"CVSS:{version}/AV:P/AC:L/E:{e}"
    return CvssEntry(version=version, vector=v, source=source, source_kind=kind, record="nvd", exploit_maturity=e)


ROW_6A = {"id": "R1", "url": "u", "origin": "nvd", "category": rules.CAT_6A, "named_product_attacked": True,
          "result_reported": True, "side_channel_or_fi": False, "quote": "we obtained a root shell", "quote_verified": True}
GOOD = {
    "PAD": {"letter": "E", "location_passage_id": "P2", "passage_id": "P2", "quote": "attached wires to the UART pads on the mainboard", "reason": "PAD rule 2 -> Extended.", "depth_unknown": False},
    "ES": {"letter": "D", "passage_id": "P2", "quote": "we obtained a root shell on the device",
           "reason": 'ES: demonstration on the named product | "we obtained a root shell on the device" | R1 -> Demonstrated',
           "content_type": "demonstration on the named product", "reference": "R1", "rationale": "source 6a",
           "w_vendor_asserted": False, "attacks_reported": False},
    "HL": {"letter": "F", "passage_id": "P2", "quote": "UART pads on the mainboard", "reason": "HL rule 2 -> Firmware.", "root_unpatchable": False},
    "AS": {"letter": "I", "passage_id": "P2", "quote": "ACME X1000 advisory", "reason": "AS rule 4 -> Isolated.", "as_unknown": False, "as_evidence": "none"},
    "MS": {"letter": "F", "passage_id": "P2", "quote": "Fixed in firmware 2.0.1 for all models.", "reason": "[MS tag: direct] MS rule 3 -> Fixed.",
           "ms_tag": "direct", "root_unpatchable": False},
}


def checks(cfg, rows=(ROW_6A,), ev=None, **changes):
    cells = copy.deepcopy(GOOD)
    for dim, upd in changes.items():
        cells[dim].update(upd)
    return {(f["check"], f["dim"]) for f in rules.run_checks(cells, ev or make_ev(), list(rows), cfg)}


# ---- lookups -----------------------------------------------------------------
def test_kev_makes_es_at_least_active(cfg):
    ev = make_ev(kev=True)
    assert rules.es_lookup(ev, cfg)["floor"] == "A"
    es = dict(GOOD["ES"])
    adj = rules.apply_es_lookups(es, ev, [ROW_6A], cfg)
    assert es["letter"] == "A" and adj[0]["old"] == "D" and adj[0]["basis"] == "KEV listed 2099-02-02"
    assert es["quote"] == "" and es["passage_id"] == ""  # a lookup, not a quotation
    es["reason"] = rules.assemble_es_reason(es)
    assert es["reason"].startswith('ES: CISA KEV listing | "KEV listed 2099-02-02" | CISA KEV catalogue') and es["reason"].endswith("-> Active")
    assert rules.run_checks({**copy.deepcopy(GOOD), "ES": es}, ev, [ROW_6A], cfg) == []  # format, C8 and C4 all hold


@pytest.mark.parametrize("e,version,floor", [("P", "3.1", "D"), ("F", "3.1", "W"), ("H", "3.1", "W"), ("A", "4.0", "W"),
                                             ("P", "4.0", "D"), ("U", "3.1", None)])
def test_vendor_e_value_rule(cfg, e, version, floor):
    assert rules.es_lookup(make_ev(cvss=[vec(e, version=version)]), cfg)["floor"] == floor


def test_third_party_and_non_cna_e_values_are_ignored(cfg):
    assert rules.es_lookup(make_ev(cvss=[vec("F", source="cna@vuldb.com")]), cfg)["floor"] is None
    assert rules.es_lookup(make_ev(cvss=[vec("F", source="cisa-adp", kind="other")]), cfg)["floor"] is None
    look = rules.es_lookup(make_ev(cvss=[vec("F", source="cna@vuldb.com")]), cfg)
    assert look["third_party_e"][0]["E"] == "F"  # recorded as a pointer


def test_vendor_e_f_without_artifact_is_flagged_w_vendor_asserted(cfg):
    ev = make_ev(cvss=[vec("F")])
    es = {**GOOD["ES"], "letter": "T"}
    adj = rules.apply_es_lookups(es, ev, [], cfg)
    assert es["letter"] == "W" and es["w_vendor_asserted"] is True and {a["rule"] for a in adj} == {"lookup", "w_vendor_asserted"}
    es["reason"] = rules.assemble_es_reason(es)
    assert ("C4", "ES") not in {(f["check"], f["dim"]) for f in rules.run_checks({**copy.deepcopy(GOOD), "ES": es}, ev, [], cfg)}


def test_lookups_never_lower_a_level(cfg):
    es = {**GOOD["ES"], "letter": "W"}
    assert rules.apply_es_lookups(es, make_ev(cvss=[vec("P")]), [ROW_6A], cfg) == [] and es["letter"] == "W"


# ---- C1-C8 ---------------------------------------------------------------------
def test_clean_labels_pass(cfg):
    assert checks(cfg) == set()


def test_c1_depth_unknown_requires_transient(cfg):
    assert checks(cfg, PAD={"depth_unknown": True}) == {("C1", "PAD")}
    assert checks(cfg, PAD={"depth_unknown": True, "letter": "T", "quote": ""}) == set()


def test_c2_tag_must_belong_to_letter(cfg):
    assert ("C2", "MS") in checks(cfg, MS={"ms_tag": "declined"})
    assert checks(cfg, MS={"letter": "U", "ms_tag": "declined", "reason": "[MS tag: declined] x"}) == set()


def test_c3_unpatchable_root_cannot_be_fixed_without_recall(cfg):
    assert checks(cfg, HL={"root_unpatchable": True}) == {("C3", "MS")}
    ev = make_ev()
    ev.references[0].excerpts[0].text += " ACME will replace affected units under a recall programme."
    assert checks(cfg, ev=ev, HL={"root_unpatchable": True},
                  MS={"quote": "ACME will replace affected units under a recall programme."}) == set()


def test_c4_weaponized_and_active_need_support(cfg):
    w = {"letter": "W", "reason": 'ES: released exploit code | "x" | R1 -> Weaponized'}
    assert ("C4", "ES") in checks(cfg, ES=w)  # only a 6a row
    row_3a = {**ROW_6A, "category": rules.CAT_3A}
    assert ("C4", "ES") not in checks(cfg, rows=[row_3a], ES=w)
    assert ("C4", "ES") in checks(cfg, rows=[{**row_3a, "quote_verified": False}], ES=w)  # unverified quote: no support
    sc = {**ROW_6A, "category": rules.CAT_3B, "side_channel_or_fi": True}
    assert ("C4", "ES") in checks(cfg, rows=[sc], ES=w)  # side channel / FI without a tool caps at D
    assert ("C4", "ES") not in checks(cfg, rows=[{**sc, "side_channel_or_fi": False}], ES=w)
    a = {"letter": "A", "reason": 'ES: x | "y" | z -> Active'}
    assert ("C4", "ES") in checks(cfg, ES=a)
    v4 = make_ev(cvss=[vec("A", version="4.0")])
    assert ("C4", "ES") in checks(cfg, ev=v4, ES=a)
    assert ("C4", "ES") not in checks(cfg, ev=v4, ES={**a, "attacks_reported": True})


def test_c5_demonstrated_needs_result_reproducer_or_vendor_e_p(cfg):
    no_result = {**ROW_6A, "category": "descriptive-analysis-only", "result_reported": False}
    assert ("C5", "ES") in checks(cfg, rows=[no_result])
    assert ("C5", "ES") not in checks(cfg, rows=[{**no_result, "category": rules.CAT_6B}])
    assert ("C5", "ES") not in checks(cfg, rows=[no_result], ev=make_ev(cvss=[vec("P")]))
    exploit_tag_only = {**no_result, "nvd_tags": ["Exploit"]}  # the NVD tag never supports a level
    assert ("C5", "ES") in checks(cfg, rows=[exploit_tag_only])


def test_c6_architectural_needs_named_evidence(cfg):
    assert checks(cfg, AS={"letter": "A"}) == {("C6", "AS")}
    assert checks(cfg, AS={"letter": "A", "as_evidence": "catalog part"}) == set()


def test_c7_reason_formats(cfg):
    assert ("C7", "ES") in checks(cfg, ES={"reason": "Demonstrated because of the advisory."})
    assert ("C7", "ES") in checks(cfg, ES={"reason": 'ES: demo | "q" | R1 -> Weaponized'})  # level word != letter
    assert ("C7", "MS") in checks(cfg, MS={"reason": "MS rule 3 -> Fixed."})
    assert ("C7", "MS") in checks(cfg, MS={"reason": "[MS tag: upstream] MS rule 3 -> Fixed."})  # tag differs from ms_tag


def test_c8_quote_is_checked_against_the_named_passage_only(cfg):
    ev = make_ev()
    desc = "A physically proximate attacker can get a root shell"
    assert checks(cfg, ev=ev, HL={"passage_id": "P1", "quote": desc}) == set()        # P1 is the NVD description
    assert checks(cfg, ev=ev, HL={"passage_id": "P2", "quote": desc}) == {("C8", "HL")}  # right text, wrong passage
    assert checks(cfg, ev=ev, HL={"passage_id": "[P2]"}) == set()                     # brackets are tolerated
    assert checks(cfg, ev=ev, HL={"passage_id": "P99"}) == {("C8", "HL")}
    assert checks(cfg, ev=ev, HL={"passage_id": ""}) == {("C8", "HL")}
    assert checks(cfg, ev=ev, HL={"passage_id": "E2"}) == {("C8", "HL")}              # an example passage ID
    why = [f["message"] for f in rules.run_checks({**copy.deepcopy(GOOD), "HL": {**GOOD["HL"], "quote": desc}}, ev, [ROW_6A], cfg)]
    assert "the text is in P1" in why[0]


def test_formatter_labels_are_not_quotable_but_fetched_text_is(cfg):
    from hscore.prompts import passage_map, quotable
    ev = make_ev()
    repo = ("GitHub repository: alice/x1000-poc\nDescription: Root shell exploit for the ACME X1000\n"
            "Created: 2099-01-01; last push: 2099-01-02; stars: 5; fork: False\n\nFiles (2):\n- exploit.py (900 bytes)\n"
            "\n----- README -----\nRun exploit.py to get a shell.")
    ev.references[0].excerpts[0].text = repo
    ev.references[0].page.detail = "github-api"  # a repository the Researcher rendered
    q = quotable(passage_map(ev)["P2"])
    assert "GitHub repository:" not in q and "Description:" not in q and "Files (2):" not in q and "README" not in q
    ok = lambda quote: checks(cfg, ev=ev, PAD={"quote": "exploit.py"}, ES={"quote": "exploit.py"}, AS={"quote": "exploit.py"},
                              MS={"quote": "exploit.py"}, HL={"quote": quote}) == set()
    assert ok("Root shell exploit for the ACME X1000")       # the fetched description text
    assert ok("alice/x1000-poc") and ok("exploit.py (900 bytes)") and ok("Run exploit.py to get a shell.")
    assert not ok("Description: Root shell exploit for the ACME X1000")   # includes the label
    assert not ok("GitHub repository: alice/x1000-poc")
    assert not ok("alice/x1000-poc Root shell exploit")                    # runs across a label
    assert not ok("stars: 5")                                              # a line the formatter composed


def test_c8_quotes_must_be_word_for_word(cfg):
    assert checks(cfg, PAD={"quote": "attached   wires to the\nUART pads on the mainboard"}) == set()  # whitespace only
    assert checks(cfg, PAD={"quote": "attached wires to UART pads"}) == {("C8", "PAD")}
    assert checks(cfg, PAD={"quote": "opened the case ... obtained a root shell"}) == {("C8", "PAD")}
    assert checks(cfg, HL={"quote": ""}) == {("C8", "HL")}
    assert checks(cfg, ES={"letter": "T", "quote": "", "reason": 'ES: none | "" | none -> Theoretical'}) == set()
    assert checks(cfg, MS={"letter": "U", "ms_tag": "unknown", "quote": "", "reason": "[MS tag: unknown] x"}) == set()
    assert checks(cfg, AS={"as_unknown": True, "quote": ""}) == set()


# ---- prompts ----------------------------------------------------------------------
@pytest.fixture(scope="module")
def doc(cfg):
    return fewshot.load(cfg.path("data/fewshot/examples_v2.json"))


@pytest.mark.parametrize("dim", ["PAD", "ES", "HL", "AS", "MS"])
def test_prompt_structure_and_fixed_prefix(cfg, rubric, doc, guard, dim):
    a = scorer_messages(dim, rubric, doc, make_ev("CVE-2099-0001"))
    b = scorer_messages(dim, rubric, doc, make_ev("CVE-2099-0002"))
    assert [m["role"] for m in a] == ["system", "user"]
    assert a[0] == b[0] and a[1] != b[1]  # the system message is identical for every CVE (cacheable prefix)
    kinds = [p["kind"] for p in a[0]["parts"]]
    assert kinds[:3] == ["system", "rubric", "instruction"] and set(kinds[3:]) == {"fewshot_input", "fewshot_output"}
    assert 6 <= kinds.count("fewshot_input") <= fewshot.CORE_MAX[dim] and kinds.count("fewshot_input") == kinds.count("fewshot_output")
    assert a[0]["parts"][1]["text"].endswith(rubric.for_agent([dim]))  # the full section, never summarised
    for other in {"PAD", "ES", "HL", "AS", "MS"} - {dim}:
        assert rubric.dimension(other) not in a[0]["parts"][1]["text"]
    assert [p["kind"] for p in a[1]["parts"]] == ["target_evidence", "instruction"]
    target, system_text = a[1]["parts"][0]["text"], "\n".join(p["text"] for p in a[0]["parts"])
    assert "<<<TARGET P1\n" in target and "\nTARGET P1>>>" in target and "[P1] NVD description" in target
    assert "<<<TARGET" not in "".join(p["text"] for p in a[0]["parts"] if p["kind"].startswith("fewshot"))
    assert "=== EXAMPLE EVIDENCE" in system_text and "[E1] NVD description\n(((" in system_text
    assert "Quotes may come ONLY from the TARGET passages" in system_text
    assert "Never quote from the rubric, from the instructions or from the calibration examples" in system_text
    assert '"passage_id"' in a[1]["parts"][1]["text"]
    if dim != "ES":
        assert "<<<TARGET P2\n" in target  # the reference passages are numbered too
    assert "CVE-2099-0001" not in a[1]["parts"][1]["text"]  # strict parts never name the target
    assert "CVE-2099-0001" in a[1]["parts"][0]["text"]
    plain, events = guard.process(a, target_cve="CVE-2099-0001")  # passes the leak guard as built
    assert plain[0]["content"].startswith("You score") and events == []
    for p in a[0]["parts"]:
        if p["kind"] == "fewshot_output":
            assert "sheet_quote" not in p["text"] and "label_status" not in p["text"]


def test_reader_prompt_has_es_section_and_no_examples(rubric, guard):
    ev = make_ev()
    m = reader_messages(rubric, ev, ev.references[0])
    assert all(p["kind"] in STRICT_KINDS for p in m[0]["parts"]) and len(m[0]["parts"]) == 2
    assert "Classifying a reference" in m[0]["parts"][1]["text"]
    assert ADV in m[1]["parts"][0]["text"] and "NVD tags (pointers only): Exploit" in m[1]["parts"][0]["text"]
    assert "<<<TARGET P2\n" + ADV + "\nTARGET P2>>>" in m[1]["parts"][0]["text"] and "<<<TARGET P3" not in m[1]["parts"][0]["text"]
    guard.process(m, target_cve=ev.cve)


# ---- reader + runner with a fake model ------------------------------------------------
class FakeClient:
    model_key = "fake-model"

    def __init__(self, replies, fail=()):
        self.replies, self.fail, self.calls, self.messages = dict(replies), set(fail), [], []

    def temperature_used(self):
        return 0

    def call(self, agent, messages, schema, *, cve=None):
        self.calls.append(agent)
        self.messages.append((agent, messages))
        if agent in self.fail:
            raise ItemFailed(f"{agent}: invalid reply after one repair prompt")
        r = self.replies[agent]
        if isinstance(r, list):  # a sequence of replies, one per call
            r = r.pop(0) if len(r) > 1 else r[0]
        return schema.model_validate(r).model_dump(mode="json")


REPLIES = {
    "reference_reader": {"category": rules.CAT_6A, "named_product_attacked": True, "result_reported": True,
                         "side_channel_or_fi": False, "passage_id": "P2", "quote": "After boot we obtained a root shell on the device."},
    "pad_scorer": {**GOOD["PAD"], "confidence": "High", "path_scored": "UART pads"},
    "es_scorer": {**{k: v for k, v in GOOD["ES"].items() if k != "reason"}, "confidence": "High", "source_unread": False},
    "critic": {"findings": []},
    "arbitrator": {"decision": "keep", "confident": True, "reason": "PAD rule 2 holds."},
    "reference_reader_quote_repair": {"passage_id": "P2", "quote": "After boot we obtained a root shell on the device."},
    "hl_scorer": {**GOOD["HL"], "confidence": "High"},
    "as_scorer": {**GOOD["AS"], "confidence": "Medium"},
    "ms_scorer": {k: v for k, v in {**GOOD["MS"], "confidence": "High", "new_device_fix": False}.items() if k != "root_unpatchable"},
}


def test_reader_skips_unreadable_and_dedupes_identical_text(rubric):
    client = FakeClient(REPLIES)
    rows = read_references(client, rubric, make_ev())
    assert client.calls == ["reference_reader"]  # one call: R2 has the same text, R3 is unreadable
    assert [r["category"] for r in rows] == [rules.CAT_6A, rules.CAT_6A, "source-unread"]
    assert rows[1]["same_text_as"] == "R1" and rows[2]["unreadable_reason"] == "404" and rows[0]["quote_verified"]
    assert (rows[0]["passage_id"], rows[1]["passage_id"]) == ("P2", "P3") and rows[1]["quote_verified"]  # the twin passage
    wrong = FakeClient({**REPLIES, "reference_reader": {**REPLIES["reference_reader"], "passage_id": "P1"}},
                       fail={"reference_reader_quote_repair"})
    assert read_references(wrong, rubric, make_ev())[0]["quote_verified"] is False  # P1 is not this reference's passage
    bad = FakeClient({**REPLIES, "reference_reader": {**REPLIES["reference_reader"], "quote": "we fully pwned it"}},
                     fail={"reference_reader_quote_repair"})
    assert read_references(bad, rubric, make_ev())[0]["quote_verified"] is False  # repair failed too


def test_runner_scores_a_cve(cfg, rubric, doc):
    client = FakeClient(REPLIES)
    rec = score_cve(make_ev(), client, Context(cfg, rubric, doc, "run-x"))
    assert rec.status == "ok" and rec.check_failures == [] and rec.failure == ""
    assert rec.letters() == {"PAD": "E", "ES": "D", "HL": "F", "AS": "I", "MS": "F"}
    assert rec.hscore == 4.0 and rec.vector == "H-SCORE:4.0/PAD:E/ES:D/HL:F/AS:I/MS:F"  # computed by code
    assert sorted(client.calls) == sorted(["reference_reader", "pad_scorer", "es_scorer", "hl_scorer", "as_scorer",
                                           "ms_scorer", "critic"])  # no finding: no re-score, no second round
    assert client.calls[-1] == "critic" and rec.critic_findings == [] and rec.arbitration == [] and rec.rescored == []
    assert rec.ES.reason == 'ES: demonstration on the named product | "we obtained a root shell on the device" | R1 -> Demonstrated source 6a'
    assert rec.MS.reason.startswith("[MS tag: direct] ") and rec.review_reasons == []
    assert {getattr(rec, d).label_status for d in ("PAD", "ES", "HL", "AS", "MS")} == {"verified"}
    assert client.calls.index("hl_scorer") < client.calls.index("ms_scorer")
    assert client.calls.index("reference_reader") < client.calls.index("es_scorer")
    assert rec.ES.capec_context.startswith("CAPEC: High") and "NVD Exploit tag: R1" in rec.ES.pointers
    assert rec.cvss_v3.base_score == 6.8 and rec.cvss_v3.band == "Medium" and len(rec.evidence_refs) == 3
    assert rec.model == "fake-model" and rec.rubric_version == "2.0" and rec.fewshot_sha256 == doc["sha256"]
    assert all(getattr(rec, d).source == "model" for d in ("PAD", "ES", "HL", "AS", "MS"))
    json.loads(rec.model_dump_json())


def test_runner_kev_lookup_overrides_model_and_ms_gets_hl_flag(cfg, rubric, doc):
    replies = {**REPLIES, "hl_scorer": {**REPLIES["hl_scorer"], "root_unpatchable": True}}
    rec = score_cve(make_ev(kev=True), FakeClient(replies), Context(cfg, rubric, doc, "run-x"))
    assert rec.ES.letter == "A" and rec.rule_adjustments[0]["new"] == "A" and rec.ES.reason.endswith("-> Active")
    assert rec.MS.root_unpatchable is True and rec.HL.root_unpatchable is True
    # MS rule 1 (code): an unpatchable root cannot be Fixed without a quoted recall -> unknown, and queued for review
    assert rec.MS.letter == "U" and rec.MS.ms_tag == "unknown" and rec.MS.label_status == "computed-default"
    assert any(a["rule"] == "rule1" for a in rec.rule_adjustments) and "MS:rule1-confirm" in rec.review_reasons
    assert rec.MS.reason.startswith("[MS tag: unknown] [root-unpatchable] MS rule 1 (set by code)")
    assert rec.check_failures == [] and rec.status == "review" and rec.hscore is not None


def test_runner_failed_agent_gives_failed_status_not_a_drop(cfg, rubric, doc):
    rec = score_cve(make_ev(), FakeClient(REPLIES, fail={"hl_scorer"}), Context(cfg, rubric, doc, "run-x"))
    assert rec.status == "failed" and "HL" in rec.failure and "MS: not scored because HL failed" in rec.failure
    assert rec.hscore is None and rec.vector is None and rec.PAD.letter == "E" and rec.HL.letter == ""


def test_runner_rejected_cve_scores_nothing(cfg, rubric, doc):
    ev = make_ev()
    ev.rejected = True
    client = FakeClient(REPLIES)
    rec = score_cve(ev, client, Context(cfg, rubric, doc, "run-x"))
    assert rec.status == "rejected" and client.calls == [] and rec.hscore is None


def test_rubric_is_v2_final_and_pad_prompt_has_rule_4(rubric, doc):
    assert rubric.text.splitlines()[0].startswith("# H-SCORE v2.0 (final)") and rubric.version == "2.0"
    pad = "\n".join(p["text"] for p in scorer_messages("PAD", rubric, doc, make_ev())[0]["parts"])
    assert "4. Naming an interface or component is not a location." in pad
    assert "otherwise tag `depth-unknown`" in pad and "a UART/JTAG named with no location is `depth-unknown`" in pad
    for cve in ("CVE-2026-1410", "CVE-2026-1411", "CVE-2019-9536"):  # two UART depth-unknown cases and alloc8
        assert f"CVE: {cve}\n" in pad


def test_partial_rescore_keeps_other_dimensions(cfg, rubric, doc):
    ctx = Context(cfg, rubric, doc, "run-x")
    first = score_cve(make_ev(), FakeClient(REPLIES), ctx)
    changed = {**REPLIES, "es_scorer": {**REPLIES["es_scorer"], "letter": "T", "quote": "", "passage_id": "",
                                        "content_type": "descriptive analysis only", "reference": ""},
               "pad_scorer": {**REPLIES["pad_scorer"], "letter": "S"}}  # would change PAD if PAD were re-run
    client = FakeClient(changed)
    second = score_cve(make_ev(), client, ctx, keep=first, rerun=("ES", "MS"))
    assert sorted(client.calls) == ["critic", "es_scorer", "ms_scorer", "reference_reader"]  # PAD, HL, AS not called
    assert second.ES.letter == "T" and second.PAD == first.PAD and second.HL == first.HL and second.AS == first.AS
    assert second.hscore == 3.6 and second.vector == "H-SCORE:3.6/PAD:E/ES:T/HL:F/AS:I/MS:F" and second.status == "ok"


def test_labels_are_stripped_only_from_rendered_repositories(cfg):
    from hscore.prompts import passage_map, quotable
    ev = make_ev()
    ev.references[0].excerpts[0].text = "Description: Improper initialization in the firmware may allow escalation."
    assert quotable(passage_map(ev)["P2"]).startswith("Description: Improper initialization")  # a vendor page's own heading
    ev.references[0].page.detail = "github-api"
    assert not quotable(passage_map(ev)["P2"]).startswith("Description:")
