"""The only module that opens the reference workbook, plus the corpus list loader.

`load_reference()` reads only the allowed columns of the `Scoring` tab. It accepts the full reference sheet
and the PIPELINE COPY made by `make_pipeline_copy()` (shared with collaborators): there the 85 eval rows
keep their CVE ID, Set and input columns but no labels, and the never-read columns and the v0.4 tab are
gone. Few-shot examples come from the tuning rows and the leak guard from the eval IDs, in both.
`load_forbidden_text()` reads the never-send material (history/Note columns and
the v0.4 tab) and exists ONLY so the leak guard can block it; nothing else may
call it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import openpyxl

from .schema import DIMS, LABEL_STATUSES, LETTERS

SCORING_TAB = "Scoring"
V04_TAB = "Rubric v0.4 (superseded)"

INPUT_COLUMNS = (
    "CVE", "Description", "NVD facts", "Affected vendors and products",
    "NVD references", "Advisory excerpts", "GitHub search", "Exploit-DB search",
)
LABEL_COLUMNS = ("Dim", "Decision", "Supporting quote", "Reason", "H-SCORE (v2, equal wt)")
SPLIT_COLUMNS = ("Set", "Label status")  # headers carry an explanatory "(...)" suffix
NEVER_READ_COLUMNS = (
    "v0.4 notes (history, superseded; see Reason)", "Note", "Rubric-defect flag", "Rubric ambiguous?",
)
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class SheetError(Exception):
    pass


@dataclass(frozen=True)
class RefLabel:
    dim: str
    decision: str
    quote: str
    reason: str
    label_status: str


@dataclass(frozen=True)
class RefCVE:
    cve: str
    set: str  # "tuning" | "eval"
    inputs: dict[str, str]
    labels: dict[str, RefLabel] = field(default_factory=dict)  # empty for a redacted eval row
    hscore: Optional[float] = None
    redacted: bool = False  # an eval row of the pipeline copy: no labels


def _column_index(header: tuple, name: str, allow_suffix: bool = False) -> int:
    hits = [
        i for i, h in enumerate(header)
        if isinstance(h, str) and (h.strip() == name or (allow_suffix and h.strip().startswith(name + " (")))
    ]
    if len(hits) != 1:
        raise SheetError(f"column {name!r}: expected exactly one match in the header, found {len(hits)}")
    return hits[0]


def _text(v) -> str:
    return "" if v is None else str(v).strip()


def _open(path: str | Path):
    wb = openpyxl.load_workbook(Path(path), read_only=True, data_only=True)
    if SCORING_TAB not in wb.sheetnames:
        raise SheetError(f"tab {SCORING_TAB!r} not found")
    return wb


def load_reference(path: str | Path, tuning_count: int = 21, eval_count: int = 85) -> list[RefCVE]:
    """Reference CVEs with their allowed inputs and labels. Asserts the 21/85 split."""
    wb = _open(path)
    try:
        rows = wb[SCORING_TAB].iter_rows(values_only=True)
        header = next(rows)
        col = {n: _column_index(header, n) for n in INPUT_COLUMNS + LABEL_COLUMNS}
        col.update({n: _column_index(header, n, allow_suffix=True) for n in SPLIT_COLUMNS})
        out: list[RefCVE] = []
        cur: dict | None = None

        def flush():
            if cur is None:
                return
            if cur["dims"] != list(DIMS):
                raise SheetError(f"{cur['cve']}: rows are {tuple(cur['dims'])}, expected {DIMS}")
            if cur["blank"] == len(DIMS):  # every label cell empty: a redacted eval row
                if cur["set"] != "eval":
                    raise SheetError(f"{cur['cve']}: a {cur['set']} row has no labels; only eval rows may be redacted")
                out.append(RefCVE(cur["cve"], cur["set"], cur["inputs"], {}, None, redacted=True))
            elif cur["blank"]:
                raise SheetError(f"{cur['cve']}: {cur['blank']} of 5 dimensions have no label; all or none must be blank")
            else:
                out.append(RefCVE(cur["cve"], cur["set"], cur["inputs"], cur["labels"], cur["hscore"]))

        for r in rows:
            dim = _text(r[col["Dim"]])
            if not dim:
                continue
            cve = _text(r[col["CVE"]])
            if cve:
                flush()
                if not CVE_RE.match(cve):
                    raise SheetError(f"bad CVE ID {cve!r}")
                if dim != "PAD":
                    raise SheetError(f"{cve}: first row is {dim}, expected PAD")
                s = _text(r[col["Set"]])
                if s not in ("tuning", "eval"):
                    raise SheetError(f"{cve}: Set is {s!r}")
                h = r[col["H-SCORE (v2, equal wt)"]]
                cur = {
                    "cve": cve, "set": s, "labels": {}, "dims": [], "blank": 0,
                    "inputs": {n: _text(r[col[n]]) for n in INPUT_COLUMNS if n != "CVE"},
                    "hscore": float(h) if h not in (None, "") else None,
                }
            if cur is None:
                raise SheetError("label row found before any CVE row")
            decision = _text(r[col["Decision"]])
            status = _text(r[col["Label status"]])
            cur["dims"].append(dim)
            if not any(_text(r[col[n]]) for n in ("Decision", "Supporting quote", "Reason", "Label status")):
                cur["blank"] += 1
                continue
            if dim not in DIMS or decision not in LETTERS[dim]:
                raise SheetError(f"{cur['cve']} {dim}: invalid decision {decision!r}")
            if status not in LABEL_STATUSES:
                raise SheetError(f"{cur['cve']} {dim}: invalid label status {status!r}")
            if dim in cur["labels"]:
                raise SheetError(f"{cur['cve']}: duplicate {dim} row")
            cur["labels"][dim] = RefLabel(
                dim, decision, _text(r[col["Supporting quote"]]), _text(r[col["Reason"]]), status
            )
        flush()
    finally:
        wb.close()

    ids = [c.cve for c in out]
    if len(set(ids)) != len(ids):
        raise SheetError("duplicate CVE in the reference sheet")
    n_t = sum(c.set == "tuning" for c in out)
    n_e = sum(c.set == "eval" for c in out)
    if (n_t, n_e) != (tuning_count, eval_count):
        raise SheetError(f"expected {tuning_count} tuning / {eval_count} eval CVEs, found {n_t} / {n_e}")
    return out


def tuning_set(refs: list[RefCVE]) -> list[RefCVE]:
    return [c for c in refs if c.set == "tuning"]


def eval_ids(refs: list[RefCVE]) -> set[str]:
    return {c.cve for c in refs if c.set == "eval"}


def set_and_label_status(refs: list[RefCVE]) -> dict[str, dict]:
    """Hook for the later validation spec: {cve: {"set": ..., "label_status": {dim: status}}}."""
    return {
        c.cve: {"set": c.set, "redacted": c.redacted,
                "label_status": {d: (None if c.redacted else c.labels[d].label_status) for d in DIMS}}
        for c in refs
    }


def is_pipeline_copy(refs: list[RefCVE]) -> bool:
    return any(c.redacted for c in refs)


def load_forbidden_text(path: str | Path) -> list[str]:
    """LEAK GUARD ONLY. Text that must never reach a model: the never-read columns and the v0.4 tab."""
    wb = _open(path)
    try:
        texts: list[str] = []
        rows = wb[SCORING_TAB].iter_rows(values_only=True)
        header = next(rows)
        present = [n for n in NEVER_READ_COLUMNS if any(isinstance(h, str) and h.strip() == n for h in header)]
        idx = [_column_index(header, n) for n in present]  # the pipeline copy has none of them
        for r in rows:
            texts.extend(_text(r[i]) for i in idx if _text(r[i]))
        if V04_TAB in wb.sheetnames:  # absent from the pipeline copy
            for r in wb[V04_TAB].iter_rows(values_only=True):
                texts.extend(_text(v) for v in r if _text(v))
        return texts
    finally:
        wb.close()


def load_corpus(path: str | Path, expected_count: int, reference_ids: set[str]) -> list[str]:
    """Corpus IDs in file order. Stops on a wrong count, a duplicate, or a missing reference CVE."""
    ids = [ln.strip() for ln in Path(path).read_text(encoding="utf-8").splitlines() if ln.strip()]
    bad = [i for i in ids if not CVE_RE.match(i)]
    if bad:
        raise SheetError(f"corpus has malformed IDs: {bad[:5]}")
    if len(set(ids)) != len(ids):
        dups = sorted({i for i in ids if ids.count(i) > 1})
        raise SheetError(f"corpus has duplicate IDs: {dups[:5]}")
    if len(ids) != expected_count:
        raise SheetError(f"corpus has {len(ids)} IDs, expected {expected_count}")
    missing = sorted(reference_ids - set(ids))
    if missing:
        raise SheetError(f"reference CVEs missing from the corpus: {missing[:5]}")
    return ids


ABOUT_TAB = "About this copy"
REDACT_COLUMNS = ("Decision", "Supporting quote", "Reason", "H-SCORE (v2, equal wt)", "Label status",
                  "GitHub search", "Exploit-DB search",  # the two search columns hold reviewers' conclusions
                  "Advisory excerpts")  # third-party text, which the shared copy must not redistribute
DROP_COLUMNS = NEVER_READ_COLUMNS  # history, Note, Rubric-defect flag, Rubric ambiguous?


def make_pipeline_copy(src: str | Path, dst: str | Path) -> dict:
    """The sheet collaborators get: tuning rows as they are; eval rows with CVE ID, Set and the input /
    evidence columns only (Decision, Supporting quote, Reason, H-SCORE and Label status blanked, and the
    GitHub search and Exploit-DB search cells too, since they hold reviewers' conclusions, and the Advisory
    excerpts cells, since they hold third-party text the pipeline does not use); the never-read
    columns and the v0.4 tab removed; an "About this copy" tab added."""
    wb = openpyxl.load_workbook(Path(src))
    if SCORING_TAB not in wb.sheetnames:
        raise SheetError(f"tab {SCORING_TAB!r} not found")
    ws = wb[SCORING_TAB]
    header = [c.value for c in ws[1]]
    find = lambda name, suffix=False: _column_index(tuple(header), name, allow_suffix=suffix) + 1  # noqa: E731
    c_cve, c_set = find("CVE"), find("Set", True)
    redact = [find(n, n in ("Label status", "Set")) for n in REDACT_COLUMNS]
    current_set, blanked, n_eval = "", 0, 0
    for row in range(2, ws.max_row + 1):
        if _text(ws.cell(row, c_cve).value):
            current_set = _text(ws.cell(row, c_set).value)
            n_eval += current_set == "eval"
        if current_set == "eval":
            for c in redact:
                cell = ws.cell(row, c)
                if isinstance(cell, openpyxl.cell.cell.MergedCell):
                    continue  # inside a merged block: holds no value of its own
                if cell.value not in (None, ""):
                    blanked += 1
                cell.value = None
    drop = sorted((i + 1 for i, h in enumerate(header) if isinstance(h, str) and h.strip() in DROP_COLUMNS), reverse=True)
    # openpyxl's delete_cols does not move merged regions: unmerge, delete, then merge again with shifted columns
    merges = [(m.min_row, m.min_col, m.max_row, m.max_col) for m in ws.merged_cells.ranges]
    for m in list(ws.merged_cells.ranges):
        ws.unmerge_cells(str(m))
    for c in drop:
        ws.delete_cols(c)
    for r1, c1, r2, c2 in merges:
        if any(c in drop for c in range(c1, c2 + 1)):
            continue  # the merged region lay in a removed column
        shift = sum(1 for c in drop if c < c1)
        ws.merge_cells(start_row=r1, start_column=c1 - shift, end_row=r2, end_column=c2 - shift)
    removed_tabs = [t for t in wb.sheetnames if t == V04_TAB]
    for t in removed_tabs:
        del wb[t]
    about = wb.create_sheet(ABOUT_TAB, 0)
    for line in ("Pipeline copy of the H-SCORE reference scoring sheet, for running the pipeline.",
                 "The 21 tuning rows are complete: they are the few-shot examples.",
                 "The 85 eval rows keep only the CVE ID, the Set column and the input / evidence columns; their "
                 "Decision, Supporting quote, Reason, H-SCORE and Label status are blank. The pipeline uses their "
                 "IDs only, for the leak guard.",
                 "The GitHub search and Exploit-DB search cells of the 85 eval rows are blank too: they held the "
                 "reviewers' conclusions from those searches.",
                 "The Advisory excerpts cells of the 85 eval rows are blank: they held third-party text, which is not "
                 "redistributed. The NVD references column links to the sources.",
                 "After the reported runs (on 2026-12-15 and 2026-12-17), the Supporting quotes of CVE-2020-13799 ES, "
                 "CVE-2025-47822 ES, CVE-2020-25082 ES and CVE-2025-7396 MS were replaced with text from the source, and "
                 "working remarks, including levels considered before the labels were frozen, were removed from 16 Reasons. "
                 "The labels did not change. data/fewshot/examples_v2.json keeps the earlier text, because it is the exact "
                 "file those runs used.",
                 "Removed: the history, Note, Rubric-defect flag and Rubric ambiguous? columns, and the Rubric v0.4 tab.",
                 "Do not fill in the eval rows."):
        about.append([line])
    Path(dst).parent.mkdir(parents=True, exist_ok=True)
    wb.save(Path(dst))
    return {"eval_cves": n_eval, "cells_blanked": blanked,
            "columns_removed": [header[c - 1] for c in sorted(drop)], "tabs_removed": removed_tabs}
