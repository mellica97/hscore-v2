"""Phase 3: few-shot builder."""
import json

import pytest

from hscore import fewshot
from hscore.evidence import Evidence, Excerpt, NvdFacts, Page, Reference
from hscore.reference_sheet import RefCVE, RefLabel, tuning_set
from hscore.schema import DIMS, LETTERS

PAGE = ("ACME X1000 advisory. We opened the case and attached wires to the UART pads on the mainboard. "
        "After boot we obtained a root shell on the device. Solution: No fix is planned for this product. "
        "The vendor was notified on 2099-01-01 and did not respond. " + "Filler sentence about nothing. " * 80)


def test_parse_reason_tags_and_was_notes():
    r, f, u = fewshot.parse_reason("PAD", "[PAD tag: depth-unknown] PAD rule 3: no action described -> Transient. [was Extended, inferred]")
    assert r == "[PAD tag: depth-unknown] PAD rule 3: no action described -> Transient." and f == {"depth_unknown": True} and u == []
    r, f, u = fewshot.parse_reason("MS", "[MS tag: unknown] [root-unpatchable] [new-device-fix] MS rule 1 -> computed. [was Mitigated]")
    assert f == {"ms_tag": "unknown", "root_unpatchable": True, "new_device_fix": True} and "[was" not in r
    _, f, _ = fewshot.parse_reason("AS", "[AS evidence: catalog part] AS rule 2 -> Architectural.")
    assert f == {"as_unknown": False, "as_evidence": "catalog part"}
    _, f, _ = fewshot.parse_reason("AS", "AS rule 5 fallback [as-unknown] -> Isolated.")
    assert f == {"as_unknown": True, "as_evidence": "none"}
    _, f, _ = fewshot.parse_reason("ES", 'ES: vendor statement | "E:F" | advisory -> Weaponized (4a), W-vendor-asserted. [source-unread 2026-11-10] [CAPEC: High]')
    assert f == {"source_unread": True, "w_vendor_asserted": True, "capec_context": "CAPEC: High", "content_type": "vendor statement"}
    assert fewshot.parse_reason("MS", "[MS tag: workaround] x")[2] == ["MS tag: workaround"]
    assert fewshot.parse_reason("HL", "x [some new tag] y")[2] == ["some new tag"]


def test_quote_status_and_note_filter():
    ev = fewshot._norm('The vendor  was contacted early.\nWe gained a root shell on the device. Solution: "SySS is not aware of a solution".')
    assert fewshot.quote_status("the vendor was contacted early.", ev) == "verbatim"
    assert fewshot.quote_status("The vendor was contacted ... a root shell on the device", ev) == "verbatim-in-segments"
    assert fewshot.quote_status('SYSS advisory, Solution: "SySS is not aware of a solution"; vendor notified', ev) == "quoted-passages"
    assert fewshot.quote_status('Paper: "we gained a root shell on the device" and "the key was extracted fully"', ev) == "partial"
    assert fewshot.quote_status("NVD reference tagged Exploit: example.org [Exploit]", ev) == "missing"
    assert fewshot.quote_status("  ", ev) == "empty"
    for note in ("NVD reference tagged Exploit: example.org [Exploit]", "Products: apple:iphone_3gs",
                 "gztozed:zlt_m30s_firmware", "NVD CPE 'up to (excluding)' 2.0", "In CISA KEV: Yes",
                 "CWE-203 -> CWE-200 CAPEC High; no Exploit tag", "cpe:2.3:o:acme:x:*"):
        assert fewshot.is_note(note), note
    for real in ("We opened the case and obtained a root shell.", "Update to firmware 2.0.1, which disables the console."):
        assert not fewshot.is_note(real)


def _ref(cve="CVE-2099-0001", set_="tuning", pad_quote="attacker can get a shell"):
    labels = {d: RefLabel(d, LETTERS[d][0], "Products: acme:x1000_firmware", f"{d} rule 1 -> level. [was other]", "verified") for d in DIMS}
    labels["PAD"] = RefLabel("PAD", "E", pad_quote, 'PAD rule 2: the write-up says "attached wires to the UART pads on the mainboard" -> Extended.', "verified")
    labels["ES"] = RefLabel("ES", "D", "NVD reference tagged Exploit: x.example [Exploit]",
                            'ES: demonstration on the named product | "we obtained a root shell on the device" | x.example -> Demonstrated (6a).', "verified")
    labels["MS"] = RefLabel("MS", "U", "Advisory: 'No fix is planned for this product' (2099)",
                            '[MS tag: declined] [root-unpatchable] MS rule 4: "this passage is not in the page at all" -> Unremediated.', "verified")
    return RefCVE(cve, set_, {}, labels, 5.0)


def _ev(cve="CVE-2099-0001"):
    page = Page(url="https://x.example/a", readable=True, fetched="2099-01-01T00:00:00Z")
    ev = Evidence(cve=cve, snapshot_id="S-test", snapshot_date="2099-01-01",
                  nvd=NvdFacts(description="A physically proximate attacker can get a shell.", vuln_status="Analyzed",
                               cvss_v3={"version": "3.1", "vector": "CVSS:3.1/AV:P/AC:L", "base_score": 6.8},
                               products=["acme:x1000_firmware"]),
                  references=[Reference(id="R1", url=page.url, origin="nvd", page=page,
                                        excerpts=[Excerpt(id="R1.1", kind="full-text", start=0, end=len(PAGE), text=PAGE)])])
    ev.evidence_sha256 = ev.compute_hash()
    return ev


def _build(fixes=None, **kw):
    return fewshot.build([_ref(**kw)], {"CVE-2099-0001": _ev()}, "2.0", "r" * 64, "s" * 64, fixes)


def test_only_tuning_cves():
    with pytest.raises(fewshot.FewshotError, match="not a tuning CVE"):
        fewshot.build_example(_ref(set_="eval"), _ev(), {})


def test_quote_shown_only_when_verbatim_and_never_a_note():
    doc, fixes, reason_missing = _build()
    out = doc["examples"][0]["outputs"]
    assert out["PAD"]["quote"] == "attacker can get a shell" and out["PAD"]["sheet_quote_status"] == "verbatim"
    for d in ("ES", "HL", "AS", "MS"):  # rater notes / annotated notes: the quote field is omitted
        assert "quote" not in out[d] and out[d]["quote_basis"] == "omitted"
        assert out[d]["sheet_quote"]  # the sheet's cell is kept for the record, unchanged
    assert "[was" not in json.dumps(doc)
    assert out["HL"]["root_unpatchable"] is True and out["MS"]["ms_tag"] == "declined"
    shown = fewshot.select(doc, "ES", "all")[0]["output"]
    assert set(shown) == {"letter", "content_type", "reference", "rationale", "source_unread", "w_vendor_asserted"}
    assert shown["reference"] == "x.example" and shown["rationale"].startswith('"we obtained a root shell on the device"')
    ms = fewshot.select(doc, "MS", "all")[0]["output"]
    assert ms["reason"] == "MS rule 4: \"this passage is not in the page at all\" -> Unremediated." and ms["ms_tag"] == "declined"


def test_quote_fix_proposals_and_reason_check():
    doc, fixes, reason_missing = _build()
    by = {r["dim"]: r for r in fixes}
    assert set(by) == {"ES", "HL", "AS", "MS"}  # PAD is verbatim: nothing to fix
    assert by["MS"]["proposed_quote"] == "Solution: No fix is planned for this product." and by["MS"]["source_url"] == "https://x.example/a"
    assert "old cell" in by["MS"]["basis"]
    assert by["ES"]["proposed_quote"] == "After boot we obtained a root shell on the device." and "the reason" in by["ES"]["basis"]
    assert by["AS"]["proposed_quote"] == "" and by["AS"]["source_url"] == "" and by["AS"]["basis"] == "no Evidence passage fits"
    assert all(r["approved"] == "" for r in fixes)
    for r in fixes:  # every proposal is word for word in the Evidence and is not a note
        if r["proposed_quote"]:
            assert r["proposed_quote"] in PAGE and not fewshot.is_note(r["proposed_quote"])
    assert reason_missing == [{"cve": "CVE-2099-0001", "dim": "MS", "passage": "this passage is not in the page at all"}]


def test_approved_fix_is_used_and_checked(tmp_path):
    _, fixes, _ = _build()
    for r in fixes:
        if r["dim"] == "MS":
            r["approved"] = "yes"
    p = tmp_path / "quote_fixes.csv"
    fewshot.save_fixes(fixes, p)
    loaded = fewshot.load_fixes(p)
    doc, fixes2, _ = _build(loaded)
    out = doc["examples"][0]["outputs"]
    assert out["MS"]["quote"] == "Solution: No fix is planned for this product." and "approved" in out["MS"]["quote_basis"]
    assert out["MS"]["passage_id"].startswith("E") and out["MS"]["passage_id"] != "E1"
    assert "No fix is planned for this product." in doc["examples"][0]["inputs"]["MS"]  # the quoted passage is in the input
    assert "quote" not in out["ES"]  # proposed but not approved: still omitted
    assert {r["dim"]: r["approved"] for r in fixes2}["MS"] == "yes"  # approval survives a rebuild
    loaded[("CVE-2099-0001", "ES")]["proposed_quote"] = "my trimmed text"  # reviewed rows are kept as the reviewer left them
    assert {r["dim"]: r["proposed_quote"] for r in _build(loaded)[1]}["ES"] == "my trimmed text"
    loaded[("CVE-2099-0001", "MS")]["proposed_quote"] = "A sentence that is not in the evidence."
    out = _build(loaded)[0]["examples"][0]["outputs"]["MS"]  # approved but not in the Evidence: never shown
    assert "quote" not in out and "not word for word" in out["quote_basis"]
    loaded[("CVE-2099-0001", "MS")]["proposed_quote"] = "acme:x1000_firmware"
    out = _build(loaded)[0]["examples"][0]["outputs"]["MS"]
    assert "quote" not in out and out["quote_basis"].startswith("omitted")


def test_example_input_is_header_plus_relied_on_passages():
    doc, _, _ = _build()
    ex = doc["examples"][0]
    inp = ex["inputs"]
    for d in DIMS:
        assert inp[d].startswith(fewshot.EX_OPEN + "\nCVE: CVE-2099-0001\n") and inp[d].endswith(fewshot.EX_CLOSE)
        assert "[E1] NVD description\n(((\nA physically proximate attacker can get a shell.\n)))" in inp[d]
        assert "CVSS vector: v3.1 CVSS:3.1/AV:P/AC:L (base 6.8)" in inp[d] and "acme:x1000_firmware" in inp[d]
        assert len(inp[d]) <= 2500 and "<<<" not in inp[d] and "TARGET" not in inp[d]  # never the target's delimiters
    assert "attached wires to the UART pads on the mainboard" in inp["PAD"] and "[E2] https://x.example/a\n(((" in inp["PAD"]
    assert 1300 <= len(inp["PAD"]) <= 2300  # widened with neighbouring sentences up to the target
    assert inp["AS"].count("(((") == 1  # nothing beyond the description
    body = inp["PAD"].split("[E2] https://x.example/a\n(((\n", 1)[1].split("\n)))")[0]
    assert body in PAGE  # the passage is copied word for word
    assert ex["outputs"]["PAD"]["passage_id"] == "E1"  # the shown quote is tied to the example passage holding it
    assert "passage_id" not in ex["outputs"]["ES"]


def test_required_examples_are_always_in_the_core_list(cfg):
    doc = fewshot.load(cfg.path("data/fewshot/examples_v2.json"))
    pad = doc["lists"]["core"]["PAD"]
    assert {"CVE-2026-1410", "CVE-2026-1411", "CVE-2019-9536"} <= set(pad) and len(pad) <= 8
    by = {e["cve"]: e["outputs"]["PAD"] for e in doc["examples"]}
    assert sum(by[c]["depth_unknown"] for c in pad) >= 2
    ms = fewshot.select(doc, "MS")
    assert len(ms) == 13 and len({x["output"]["ms_tag"] for x in ms}) == 13  # one example per MS tag
    assert doc["core_uncovered"]["MS"] == [] and doc["core_uncovered"]["ES"] == []
    with pytest.raises(fewshot.FewshotError, match="not a tuning CVE"):
        fewshot.core_list(doc["examples"], "PAD", required=["CVE-1999-0001"])


def test_hash_roundtrip_and_hand_edit_detected(tmp_path):
    doc, _, _ = _build()
    p = tmp_path / "examples.json"
    fewshot.save(doc, p)
    assert fewshot.load(p)["sha256"] == doc["sha256"] == _build()[0]["sha256"]
    p.write_text(p.read_text().replace('"letter": "U"', '"letter": "F"'))
    with pytest.raises(fewshot.FewshotError, match="edited by hand"):
        fewshot.load(p)


# Supporting quotes replaced in the sheet with source text on 2026-12-15 and 2026-12-17, after the runs. The few-shot
# file is pinned to those runs, so it keeps the earlier cell text in `sheet_quote`, a field that no prompt contains.
QUOTES_REPLACED_LATER = {("CVE-2020-13799", "ES"), ("CVE-2025-47822", "ES"),
                         ("CVE-2020-25082", "ES"), ("CVE-2025-7396", "MS")}


def test_stored_file_matches_the_sheet(cfg, refs, guard):
    doc = fewshot.load(cfg.path("data/fewshot/examples_v2.json"))
    tuning = tuning_set(refs)
    assert [e["cve"] for e in doc["examples"]] == [c.cve for c in tuning] and len(tuning) == 21
    for e, c in zip(doc["examples"], tuning):
        for d in DIMS:
            out = e["outputs"][d]
            assert out["letter"] == c.labels[d].decision
            assert (out["sheet_quote"] == c.labels[d].quote) is ((c.cve, d) not in QUOTES_REPLACED_LATER)
            assert "[was" not in out["reason"]
            if "quote" in out:
                assert not fewshot.is_note(out["quote"])
        assert e["unknown_tags"] == [] and e["outputs"]["MS"]["ms_tag"]
        assert e["outputs"]["MS"]["reason"].startswith("[MS tag: ") and e["outputs"]["ES"]["reason"].startswith("ES: ")
    strict = "\n".join(json.dumps(x["output"]) for d in DIMS for x in fewshot.select(doc, d, "all"))
    assert guard.violations(strict) == []  # example outputs: no eval CVE ID, no forbidden sheet text


def test_core_lists_cover_every_level_with_6_to_8_examples(cfg):
    doc = fewshot.load(cfg.path("data/fewshot/examples_v2.json"))
    for d in DIMS:
        core = fewshot.select(doc, d)  # "core" is the default list
        assert 6 <= len(core) <= fewshot.CORE_MAX[d] and set(core[0]) == {"cve", "input", "output"}
        present = {x["output"]["letter"] for x in fewshot.select(doc, d, "all")}
        assert {x["output"]["letter"] for x in core} == present  # every level the tuning set has
        assert all(len(x["input"]) <= 2600 for x in core)
        assert not any(k.startswith("letter:") for k in doc["core_uncovered"][d])
    with pytest.raises(fewshot.FewshotError):
        fewshot.select(doc, "PAD", "tiny")


def test_pad_core_examples_never_show_extended_without_a_location(cfg):
    doc = fewshot.load(cfg.path("data/fewshot/examples_v2.json"))
    for x in fewshot.select(doc, "PAD"):
        if x["output"]["letter"] in ("E", "S"):
            loc = x["output"].get("location_passage_id")
            assert loc and x["output"]["passage_id"] == loc and f"[{loc}]" in x["input"]
