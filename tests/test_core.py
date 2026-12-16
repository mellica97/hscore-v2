"""Phase 1: schema, config, rubric splitting, score maths, recompute, sheet and corpus loading."""
import copy
import json

import pytest
import yaml
from pydantic import ValidationError

import recompute_scores
from hscore.config import ROOT, Config, ConfigError, load_config
from hscore.reference_sheet import (SheetError, eval_ids, load_corpus, set_and_label_status, tuning_set)
from hscore.rubric import GENERAL_HEADINGS, split_sections
from hscore.schema import DIMS, LETTERS, MS_TAGS, MSCell, PADCell, Record
from hscore.score import apply_score, hscore, vector
from hscore.store import Store


def _record(letters, model="m1", cve="CVE-2099-0001", status="ok"):
    return Record.model_validate({"cve": cve, "status": status, "model": model,
                                  **{d: {"letter": l} for d, l in letters.items()}})


# ---- schema -----------------------------------------------------------------
def test_record_roundtrip_and_spec_fields():
    r = _record(dict(PAD="T", ES="W", HL="H", AS="A", MS="M"))
    d = json.loads(r.model_dump_json())
    for key in ("cve", "status", "run_id", "model", "temperature_used", "snapshot_id", "snapshot_date",
                "rubric_version", "rubric_sha256", "fewshot_sha256", "cvss_v3", "cvss_v4", *DIMS, "hscore",
                "vector", "cvss_bt", "evidence_refs", "critic_findings", "arbitration", "review_reasons", "cost_usd"):
        assert key in d
    assert {"path_scored", "depth_unknown"} <= set(d["PAD"])
    assert {"content_type", "source_unread", "w_vendor_asserted", "capec_context", "pointers"} <= set(d["ES"])
    assert {"ms_tag", "root_unpatchable", "new_device_fix"} <= set(d["MS"])
    assert Record.model_validate(d) == r


@pytest.mark.parametrize("bad", [
    {"PAD": {"letter": "X"}}, {"ES": {"letter": "F"}}, {"MS": {"letter": "W"}}, {"MS": {"letter": "N"}},
    {"MS": {"letter": "U", "ms_tag": "workaround"}}, {"PAD": {"letter": "T", "confidence": "Certain"}},
    {"status": "done"}, {"unexpected": 1},
])
def test_schema_rejects_invalid(bad):
    with pytest.raises(ValidationError):
        Record.model_validate({"cve": "CVE-2099-0001", "status": "ok", **bad})


def test_old_ms_letters_are_gone():
    assert LETTERS["MS"] == ("F", "P", "M", "U")
    assert set(MS_TAGS) == set(LETTERS["MS"])
    with pytest.raises(ValidationError):
        MSCell(letter="W")
    assert PADCell(letter="").letter == ""


# ---- config -----------------------------------------------------------------
def test_config_defaults_are_equal_weights(cfg):
    assert cfg.weights == {d: 0.20 for d in DIMS}
    assert cfg.levels["MS"] == {"F": 0.1, "P": 0.4, "M": 0.7, "U": 1.0}
    assert cfg.llm.concurrency == 2 and cfg.llm.temperature == 0 and cfg.llm.max_tries == 5


def test_config_rejects_bad_weights_and_levels(cfg):
    raw = cfg.model_dump()
    for mutate in (lambda r: r["weights"].update(PAD=0.5),
                   lambda r: r["levels"]["MS"].update(W=0.5),
                   lambda r: r["levels"]["PAD"].pop("S"),
                   lambda r: r.update(primary_model="nope")):
        bad = copy.deepcopy(raw)
        mutate(bad)
        with pytest.raises(ValidationError):
            Config.model_validate(bad)


# ---- rubric -----------------------------------------------------------------
def test_rubric_loads_verbatim_and_splits(cfg, rubric):
    original = cfg.path(cfg.rubric.path).read_text(encoding="utf-8")
    assert rubric.text == original
    assert "".join(s.text for s in rubric.sections) == original
    assert rubric.version == "2.0" and rubric.frozen_date == "2026-11-10"
    assert len(rubric.sha256) == 64
    assert len(split_sections(original)) == 12  # preamble + 11 "##" sections


def test_rubric_dimension_sections_are_full_and_separate(rubric):
    marks = {"PAD": "Naming an interface or component is not a location",
             "ES": "Classifying a reference", "HL": "One-way rule", "AS": "Swap test",
             "MS": "Unpatchable-root rule"}
    for d in DIMS:
        sec = rubric.dimension(d)
        assert sec.startswith("## ") and f"({d})" in sec.splitlines()[0]
        assert sec in rubric.text
        for other, mark in marks.items():
            assert (mark in sec) == (other == d)


def test_rubric_general_sections(rubric):
    g = rubric.general()
    for h in GENERAL_HEADINGS:
        assert f"## {h}" in g
    assert "## Limitations" not in g and "supersedes v1" not in g
    assert not any(f"({d})" in line for d in DIMS for line in g.splitlines() if line.startswith("## "))
    prompt = rubric.for_agent(["MS"])
    assert prompt == g + rubric.dimension("MS")


# ---- score maths ------------------------------------------------------------
def test_hscore_examples(cfg):
    ex = dict(PAD="T", ES="W", HL="H", AS="A", MS="M")
    assert hscore(ex, cfg) == 8.6
    assert vector(ex, 8.6) == "H-SCORE:8.6/PAD:T/ES:W/HL:H/AS:A/MS:M"
    spec = dict(PAD="T", ES="A", HL="F", AS="P", MS="F")
    assert vector(spec, hscore(spec, cfg)) == "H-SCORE:6.6/PAD:T/ES:A/HL:F/AS:P/MS:F"
    top = dict(PAD="T", ES="A", HL="H", AS="C", MS="U")
    assert hscore(top, cfg) == 10.0 and vector(top, 10.0).startswith("H-SCORE:10.0/")
    low = dict(PAD="S", ES="T", HL="V", AS="I", MS="F")
    assert hscore(low, cfg) == 2.0


def test_hscore_equals_two_times_sum_for_every_combination(cfg):
    import itertools
    for combo in itertools.product(*(LETTERS[d] for d in DIMS)):
        letters = dict(zip(DIMS, combo))
        expected = round(2 * sum(cfg.levels[d][letters[d]] for d in DIMS) + 1e-9, 1)
        assert hscore(letters, cfg) == expected


def test_invalid_or_missing_letter_gives_no_score(cfg):
    assert hscore(dict(PAD="T", ES="W", HL="H", AS="A", MS=""), cfg) is None
    assert hscore(dict(PAD="T", ES="W", HL="H", AS="A", MS="W"), cfg) is None
    assert vector({}, None) is None
    r = apply_score(_record(dict(PAD="T", ES="W", HL="H", AS="A", MS="M"), status="failed"), cfg)
    assert r.hscore is None and r.vector is None


def test_score_matches_sheet_for_tuning_cves(cfg, refs):
    """Arithmetic check against the sheet's own H-SCORE column (tuning CVEs only)."""
    tuning = tuning_set(refs)
    assert len(tuning) == 21
    for c in tuning:
        letters = {d: c.labels[d].decision for d in DIMS}
        assert hscore(letters, cfg) == pytest.approx(c.hscore, abs=1e-9), c.cve


# ---- store + recompute_scores ---------------------------------------------------
def test_recompute_applies_weight_and_level_change_without_model_calls(cfg, tmp_path, monkeypatch):
    import hscore.llm as llm

    def boom(*a, **k):
        raise AssertionError("recompute must not make a model call")
    monkeypatch.setattr(llm.openai, "OpenAI", boom)

    store = Store(tmp_path / "state")
    letters = dict(PAD="T", ES="W", HL="H", AS="A", MS="M")
    store.save(apply_score(_record(letters), cfg), event="scored")
    store.save(_record(dict(PAD="T", ES="", HL="H", AS="A", MS="M"), cve="CVE-2099-0002", status="review"), event="scored")
    assert store.load("m1", "CVE-2099-0001").hscore == 8.6

    raw = yaml.safe_load((ROOT / "config.yaml").read_text())
    raw["weights"] = {"PAD": 0.20, "ES": 0.25, "HL": 0.20, "AS": 0.20, "MS": 0.15}
    raw["levels"]["MS"]["M"] = 0.5
    alt = tmp_path / "alt.yaml"
    alt.write_text(yaml.safe_dump(raw))

    assert recompute_scores.main(["--config", str(alt), "--state-dir", str(tmp_path / "state"), "--dry-run"]) == 0
    assert store.load("m1", "CVE-2099-0001").hscore == 8.6  # dry run changed nothing

    assert recompute_scores.main(["--config", str(alt), "--state-dir", str(tmp_path / "state")]) == 0
    rec = store.load("m1", "CVE-2099-0001")
    # 10 * (0.20*1.0 + 0.25*0.7 + 0.20*1.0 + 0.20*0.9 + 0.15*0.5) = 8.3
    assert rec.hscore == 8.3 and rec.vector == "H-SCORE:8.3/PAD:T/ES:W/HL:H/AS:A/MS:M"
    assert rec.letters() == letters
    assert store.load("m1", "CVE-2099-0002").hscore is None  # invalid label: still no composite

    events = [json.loads(l)["event"] for l in store.history.read_text().splitlines()]
    assert events == ["scored", "scored", "recompute"]

    recompute_scores.main(["--state-dir", str(tmp_path / "state")])  # back to config.yaml
    assert store.load("m1", "CVE-2099-0001").hscore == 8.6


def test_load_config_error_is_clear(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text("weights: {PAD: 1}")
    with pytest.raises(ConfigError):
        load_config(p)


# ---- reference sheet + corpus ---------------------------------------------------
def test_reference_sheet_split_and_shape(refs):
    assert len(refs) == 106
    assert len(tuning_set(refs)) == 21 and len(eval_ids(refs)) == 85
    for c in refs:
        if c.redacted:  # an eval row of the pipeline copy
            assert c.set == "eval" and c.labels == {} and c.hscore is None
            continue
        assert tuple(c.labels) == DIMS
        assert all(c.labels[d].decision in LETTERS[d] for d in DIMS)
    assert all(not c.redacted for c in tuning_set(refs))  # few-shot examples always have their labels
    hook = set_and_label_status(refs)
    assert len(hook) == 106
    assert all(set(v["label_status"]) == set(DIMS) and v["set"] in ("tuning", "eval") for v in hook.values())


def test_reference_loader_never_exposes_forbidden_columns(refs):
    allowed = {"Description", "NVD facts", "Affected vendors and products", "NVD references",
               "Advisory excerpts", "GitHub search", "Exploit-DB search"}
    assert all(set(c.inputs) == allowed for c in refs)


def test_wrong_split_counts_fail(cfg):
    from hscore.reference_sheet import load_reference
    with pytest.raises(SheetError):
        load_reference(cfg.path(cfg.inputs.reference_sheet), 20, 86)


def test_corpus_assertions(cfg, refs, tmp_path):
    ref_ids = {c.cve for c in refs}
    ids = load_corpus(cfg.path(cfg.inputs.corpus), cfg.inputs.corpus_count, ref_ids)
    assert len(ids) == 943 and len(set(ids)) == 943 and ref_ids <= set(ids)

    p = tmp_path / "c.txt"
    p.write_text("\n".join(ids[:-1]))
    with pytest.raises(SheetError, match="expected 943|missing"):
        load_corpus(p, 943, set())
    p.write_text("\n".join(ids[:-1] + [ids[0]]))
    with pytest.raises(SheetError, match="duplicate"):
        load_corpus(p, 943, set())
    drop = next(iter(ref_ids))
    p.write_text("\n".join([i for i in ids if i != drop] + ["CVE-2099-99999"]))
    with pytest.raises(SheetError, match="missing from the corpus"):
        load_corpus(p, 943, ref_ids)
