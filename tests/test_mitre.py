"""Phase 2: CWE 4.20 / CAPEC 3.9 roll-up, checked against the rubric's own reference lists."""
import hashlib
import json

import pytest

from hscore.cvss import band, exploit_maturity, parse_vector, remediation_level
from hscore.mitre import load_mitre

HM_DIRECT = [20, 22, 77, 78, 79, 94, 119, 120, 122, 129, 190, 200, 276, 287, 288, 294, 295, 306, 311, 312,
             319, 327, 345, 353, 354, 362, 367, 489, 521, 522, 538, 640, 642, 732, 798, 923, 1190, 1191, 1220,
             1299, 1300, 1326]  # the rubric's list without CWE-284 (see test_cwe_284_is_a_pillar)
HM_ROLLUP = {121: 119, 123: 119, 124: 119, 415: 119, 416: 119, 787: 119, 401: 404, 459: 404, 763: 404, 772: 404,
             457: 665, 908: 665, 909: 665, 1221: 665, 203: 200, 256: 522, 549: 522, 259: 798, 321: 798,
             313: 312, 316: 312, 863: 285, 266: 269, 281: 732, 299: 295, 540: 538, 1234: 667, 1284: 20, 1287: 20}
LOW_ONLY = [125, 126, 208, 326, 347, 400, 862, 1247, 1263, 1295, 1319]
NO_MAPPING = [191, 193, 212, 232, 252, 358, 369, 385, 476, 592, 636, 668, 670, 749, 754, 755, 912, 922]


@pytest.fixture(scope="module")
def mitre(cfg):
    return load_mitre(cfg)


def test_versions_and_recorded_hashes(cfg, mitre):
    assert (mitre.cwe_version, mitre.capec_version) == ("4.20", "3.9")
    sources = json.loads(cfg.path("data/mitre/SOURCES.json").read_text())
    for name, rec in sources.items():
        assert rec["url"].startswith("https://") and len(rec["sha256"]) == 64
        assert hashlib.sha256(cfg.path("data/mitre/" + name).read_bytes()).hexdigest() == rec["sha256"]


def test_direct_high_medium(mitre):
    for c in HM_DIRECT:
        r = mitre.rollup(str(c))
        assert r["via"] == "direct" and r["likelihood"] in ("High", "Medium"), c


def test_rollup_walks_childof_parents_in_research_view(mitre):
    for c, parent in HM_ROLLUP.items():
        r = mitre.rollup(str(c))
        assert (r["via"], r["mapped_cwe"]) == ("roll-up", str(parent)), (c, r)
        assert r["likelihood"] in ("High", "Medium"), c


def test_low_only_and_no_mapping(mitre):
    for c in LOW_ONLY:
        assert mitre.rollup(str(c))["likelihood"] == "Low", c
    for c in NO_MAPPING:
        r = mitre.rollup(str(c))
        assert r["likelihood"] is None and r["via"] == "none", c


def test_never_from_a_pillar(mitre):
    for pillar in ("664", "693", "707", "710", "284"):
        assert mitre.abstraction[pillar] == "Pillar"
        assert mitre.rollup(pillar)["likelihood"] is None


def test_cwe_284_is_a_pillar(mitre):
    """The rubric lists CWE-284 under 'High/Medium, direct', but CWE 4.20 classes it as a Pillar and
    the rubric's roll-up rule forbids taking a mapping from a Pillar. The rule is applied."""
    assert mitre.direct("284")[0] in ("High", "Medium")  # the mapping exists ...
    assert mitre.rollup("284")["via"] == "none"  # ... but is not used


def test_strongest_across_all_cwes_and_text(mitre):
    ctx = mitre.capec_context(["CWE-125", "CWE-1191", "NVD-CWE-noinfo", "CWE-476"])
    assert ctx["strongest"] in ("High", "Medium")
    assert ctx["text"].startswith("CAPEC: " + ctx["strongest"])
    assert "CWE-125 direct: Low" in ctx["text"] and "NVD-CWE-noinfo: no usable mapping" in ctx["text"]
    assert "never sets the ES level" in ctx["note"]
    assert mitre.capec_context([])["text"] == "CAPEC: none (no CWE listed)"
    assert mitre.capec_context(["CWE-476"])["strongest"] is None


def test_cvss_helpers():
    assert [band(x) for x in (None, 0, 3.9, 4.0, 6.8, 7.0, 8.9, 9.0)] == \
           [None, "None", "Low", "Medium", "Medium", "High", "High", "Critical"]
    v = "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C"
    assert parse_vector(v)["AV"] == "P" and exploit_maturity(v) == "P" and remediation_level(v) == "O"
    assert exploit_maturity("CVSS:3.1/AV:P/AC:L/E:X") is None and exploit_maturity("CVSS:3.1/AV:P") is None
    assert exploit_maturity("CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A") == "A"
