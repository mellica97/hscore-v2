"""The pipeline copy of the reference sheet (what collaborators get)."""
import openpyxl
import pytest

from hscore.leak_guard import LeakError, LeakGuard
from hscore.reference_sheet import (ABOUT_TAB, NEVER_READ_COLUMNS, V04_TAB, eval_ids, is_pipeline_copy,
                                    load_forbidden_text, load_reference, make_pipeline_copy, set_and_label_status,
                                    tuning_set)
from hscore.schema import DIMS


def test_pipeline_copy(cfg, refs, rubric, tmp_path):
    src = cfg.path(cfg.inputs.reference_sheet)
    dst = tmp_path / "pipeline.xlsx"
    info = make_pipeline_copy(src, dst)  # works on the full sheet and, unchanged, on a pipeline copy
    copy = load_reference(dst)
    assert is_pipeline_copy(copy) and len(copy) == 106
    assert len(tuning_set(copy)) == 21 and sum(c.redacted for c in copy) == 85 and info["eval_cves"] == 85
    # tuning rows unchanged, so the few-shot examples come out the same
    assert [(c.cve, c.labels, c.inputs, c.hscore) for c in tuning_set(copy)] == \
           [(c.cve, c.labels, c.inputs, c.hscore) for c in tuning_set(refs)]
    # eval rows: ID, Set and inputs kept, every label gone
    src_eval = {c.cve: c for c in refs if c.set == "eval"}
    # reviewers' search conclusions and third-party advisory text: blank for eval rows
    searches = ("GitHub search", "Exploit-DB search", "Advisory excerpts")
    for c in copy:
        if c.set == "eval":
            assert c.redacted and c.labels == {} and c.hscore is None
            assert all(c.inputs[k] == "" for k in searches)
            assert {k: v for k, v in c.inputs.items() if k not in searches} == \
                   {k: v for k, v in src_eval[c.cve].inputs.items() if k not in searches}
    assert eval_ids(copy) == eval_ids(refs)
    assert all(v["label_status"] == {d: None for d in DIMS} for v in set_and_label_status(copy).values() if v["redacted"])
    # never-read columns and the v0.4 tab are gone; an about tab explains the copy
    wb = openpyxl.load_workbook(dst, read_only=True)
    rows = list(wb["Scoring"].iter_rows(values_only=True))
    header = [h for h in rows[0] if h]
    assert not set(header) & set(NEVER_READ_COLUMNS) and V04_TAB not in wb.sheetnames and ABOUT_TAB in wb.sheetnames
    about = " ".join(str(r[0]) for r in wb[ABOUT_TAB].iter_rows(values_only=True))
    assert "GitHub search and Exploit-DB search cells of the 85 eval rows are blank" in about
    assert "Advisory excerpts cells of the 85 eval rows are blank" in about
    col = {h: i for i, h in enumerate(rows[0]) if h}
    set_col = next(i for h, i in col.items() if h.startswith("Set"))
    label_cols = [i for h, i in col.items()
                  if h.startswith(("Decision", "Supporting quote", "Reason", "H-SCORE", "Label status",
                                   "GitHub search", "Exploit-DB search", "Advisory excerpts"))]
    assert len(label_cols) == 8
    in_eval, filled = False, 0
    for r in rows[1:]:
        if r[col["CVE"]]:
            in_eval = str(r[set_col]).strip() == "eval"
        if in_eval:
            filled += sum(1 for i in label_cols if r[i] not in (None, ""))
    assert filled == 0
    wb.close()
    assert load_forbidden_text(dst) == []
    # merged blocks (the five rows of a CVE) stay on the same columns, by header name
    def merged_columns(path):
        ws = openpyxl.load_workbook(path)["Scoring"]
        hdr = [c.value for c in ws[1]]
        return sorted((hdr[m.min_col - 1], m.min_row, m.max_row) for m in ws.merged_cells.ranges)
    assert merged_columns(dst) == [m for m in merged_columns(src) if m[0] not in NEVER_READ_COLUMNS]
    # the leak guard built from the copy still blocks every eval CVE ID in strict parts
    guard = LeakGuard.from_sources(dst, rubric.text)
    assert guard.eval_ids == {c.upper() for c in eval_ids(refs)}
    target, other = sorted(eval_ids(copy))[:2]
    with pytest.raises(LeakError, match=other):
        guard.check(f"example naming {other}", target_cve=target)


def test_a_tuning_row_without_labels_is_refused(cfg, tmp_path):
    from hscore.reference_sheet import SheetError
    dst = tmp_path / "bad.xlsx"
    make_pipeline_copy(cfg.path(cfg.inputs.reference_sheet), dst)
    wb = openpyxl.load_workbook(dst)
    ws = wb["Scoring"]
    header = [c.value for c in ws[1]]
    labels = [i + 1 for i, h in enumerate(header)
              if h and h.startswith(("Decision", "Supporting quote", "Reason", "Label status"))]
    set_col = next(i for i, h in enumerate(header) if h and h.startswith("Set")) + 1
    row = next(r for r in range(2, ws.max_row + 1) if ws.cell(r, set_col).value == "tuning")
    for c in labels:  # one dimension of a tuning CVE loses its labels
        ws.cell(row, c).value = None
    wb.save(dst)
    with pytest.raises(SheetError, match="all or none must be blank"):
        load_reference(dst)
