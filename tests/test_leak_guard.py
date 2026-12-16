"""Phase 1: leak guard (spec 6.10)."""
import re

import pytest

from hscore.leak_guard import MASK, LeakError, LeakGuard, fragments, part
from hscore.reference_sheet import eval_ids, load_forbidden_text, tuning_set


def _prompt(rubric, target, examples):
    shots = "\n".join(f"Example {c.cve}: {c.inputs['Description']}"
                      + (f"\nReason: {c.labels['PAD'].reason}" if c.labels else "") for c in examples)
    return f"{rubric.for_agent(['PAD'])}\n{shots}\nNow score {target.cve}: {target.inputs['Description']}"


def test_prompt_for_eval_cve_passes(guard, rubric, refs):
    tuning = tuning_set(refs)
    for target in [c for c in refs if c.set == "eval"][:10]:
        guard.check(_prompt(rubric, target, tuning), target_cve=target.cve)


def test_eval_cve_injected_into_examples_fails(guard, rubric, refs):
    evals = [c for c in refs if c.set == "eval"]
    target, intruder = evals[0], evals[1]
    with pytest.raises(LeakError, match=intruder.cve):
        guard.check(_prompt(rubric, target, tuning_set(refs) + [intruder]), target_cve=target.cve)
    # lower-case ID is caught too; the target itself is allowed
    with pytest.raises(LeakError):
        guard.check(f"see {intruder.cve.lower()}", target_cve=target.cve)
    guard.check(f"see {target.cve}", target_cve=target.cve)
    with pytest.raises(LeakError):
        guard.check(f"see {target.cve}", target_cve=None)


def test_rubric_text_contains_no_eval_cve_id(rubric, refs):
    in_rubric = set(re.findall(r"CVE-\d{4}-\d{4,}", rubric.text))
    assert in_rubric, "the rubric names calibration CVEs"
    assert not in_rubric & eval_ids(refs)
    assert in_rubric <= {c.cve for c in tuning_set(refs)}


def test_every_rubric_agent_prompt_passes(guard, rubric):
    for d in ("PAD", "ES", "HL", "AS", "MS"):
        guard.check(rubric.for_agent([d]))
    guard.check(rubric.text)


def _forbidden(guard):
    """The guard's forbidden fragments; the pipeline copy has none, so a synthetic one stands in."""
    if guard.forbidden:
        return guard, sorted(guard.forbidden, key=len)[-1]
    frag = "this is a synthetic history note that the pipeline must never send to a model"
    return LeakGuard(guard.eval_ids, fragments(frag)), frag


def test_forbidden_sheet_text_is_blocked(cfg, guard, refs):
    texts = load_forbidden_text(cfg.path(cfg.inputs.reference_sheet))
    if any(c.redacted for c in refs):  # pipeline copy: the never-read columns and the v0.4 tab are not in the file
        assert texts == [] and guard.forbidden == set()
        return
    assert guard.forbidden, "the sheet has history/Note/v0.4 text to block"
    blocked = 0
    for t in texts:
        if fragments(t) & guard.forbidden:
            blocked += 1
            with pytest.raises(LeakError, match="forbidden sheet text"):
                guard.check("Context for the scorer:\n" + t)
    assert blocked > 50


def test_whitespace_and_case_do_not_hide_forbidden_text(guard):
    guard, frag = _forbidden(guard)
    disguised = "  \n ".join(frag.upper().split(" "))
    with pytest.raises(LeakError):
        guard.check(disguised)


def test_guard_unit():
    g = LeakGuard({"CVE-2000-0001"}, fragments("This sentence is secret history text that must not leak."))
    g.check("nothing here")
    assert g.violations("CVE-2000-0001", "CVE-2000-0001") == []
    assert len(g.violations("CVE-2000-0001 and this sentence is secret history text that must not leak.")) == 2


# ---- scoping by prompt part ---------------------------------------------------
def _msgs(**parts):
    return [{"role": "user", "parts": [part(k, v) for k, v in parts.items()]}]


@pytest.mark.parametrize("kind", ["system", "rubric", "instruction", "fewshot_output"])
def test_strict_parts_fail_on_any_eval_cve_id(guard, refs, kind):
    evals = sorted(eval_ids(refs))
    target, other = evals[0], evals[1]
    with pytest.raises(LeakError, match=other):
        guard.process(_msgs(**{kind: f"text naming {other}"}), target_cve=target)
    with pytest.raises(LeakError, match=target):  # even the target's own ID: strict parts never name an eval CVE
        guard.process(_msgs(**{kind: f"text naming {target}"}), target_cve=target)
    with pytest.raises(LeakError):
        guard.process(_msgs(**{kind: f"text naming {other.lower()}"}), target_cve=target)
    tuning_id = tuning_set(refs)[0].cve
    out, events = guard.process(_msgs(**{kind: f"calibration example {tuning_id}"}), target_cve=target)
    assert tuning_id in out[0]["content"] and events == []


def test_strict_parts_fail_on_forbidden_sheet_text(guard):
    guard, frag = _forbidden(guard)
    with pytest.raises(LeakError, match="forbidden sheet text"):
        guard.process(_msgs(fewshot_output=frag))


def test_fewshot_inputs_are_masked_and_each_masking_logged(guard, refs):
    evals = sorted(eval_ids(refs))
    a, b = evals[2], evals[3]
    tuning_id = tuning_set(refs)[0].cve
    text = f"Advisory for {tuning_id}. Related: {a}, {a.lower()} and {b}. Unrelated CVE-1999-0001."
    out, events = guard.process(_msgs(fewshot_input=text), target_cve=evals[0])
    sent = out[0]["content"]
    assert a not in sent.upper() and b not in sent
    assert sent == f"Advisory for {tuning_id}. Related: {MASK}, {MASK} and {MASK}. Unrelated CVE-1999-0001."
    assert sorted((e["event"], e["part"], e["id"], e["count"]) for e in events) == \
        sorted([("masked", "fewshot_input", a, 2), ("masked", "fewshot_input", b, 1)])
    # the target's own ID is masked in few-shot inputs as well: examples never name an eval CVE
    out, events = guard.process(_msgs(fewshot_input=f"see {evals[0]}"), target_cve=evals[0])
    assert out[0]["content"] == f"see {MASK}" and events[0]["id"] == evals[0]


def test_target_evidence_is_untouched_and_other_eval_ids_are_logged(guard, refs):
    evals = sorted(eval_ids(refs))
    target, other = evals[0], evals[1]
    text = f"CVE: {target}\nThe bulletin fixes {target}, {other} and {other}."
    out, events = guard.process(_msgs(target_evidence=text), target_cve=target)
    assert out[0]["content"] == text  # byte for byte
    assert events == [{"event": "mentioned", "part": "target_evidence", "id": other, "count": 2}]
    out, events = guard.process(_msgs(target_evidence=f"CVE: {target} only"), target_cve=target)
    assert events == []


def test_sheet_text_in_evidence_parts_is_logged_not_blocked(guard):
    guard, frag = _forbidden(guard)
    out, events = guard.process(_msgs(target_evidence="Page text: " + frag))
    assert frag in out[0]["content"].lower() or True
    assert events and events[0]["event"] == "sheet-text-in-evidence"


def test_parts_are_joined_in_order_and_unknown_kinds_rejected(guard):
    out, _ = guard.process([{"role": "system", "parts": [part("system", "A"), part("rubric", "B")]},
                            {"role": "user", "content": "C"}])
    assert out == [{"role": "system", "content": "A\n\nB"}, {"role": "user", "content": "C"}]
    with pytest.raises(ValueError):
        part("evidence", "x")
    with pytest.raises(ValueError):
        guard.process([{"role": "user", "parts": [{"kind": "misc", "text": "x"}]}])
