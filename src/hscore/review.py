"""Human review queue (spec section 8).

The pipeline sends cases it cannot resolve to review instead of scoring them on weak evidence.
Reason codes: unresolved-dispute, invalid-label (no composite score), missing-evidence,
rule1-confirm (configurable).

Overrides are final output: no later run or refresh overwrites them. `finalize()` is the single
place where overrides, label status, the score and the record status are settled.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import openpyxl
from openpyxl.styles import Alignment, Font

from .config import Config
from .evidence import Evidence
from .label_status import apply_label_status
from .prompts import passage_map
from .schema import DIMS, LETTERS, MS_TAGS, Record
from .score import apply_score

REASON_CODES = ("unresolved-dispute", "invalid-label", "missing-evidence", "rule1-confirm", "critic-finding",
                "evidence-changed")
INVALIDATING_CHECKS = ("C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10")
COLUMNS = ["cve", "model", "dimension", "reason_code", "current_letter", "current_tag", "confidence", "label_status",
           "passage_id", "quote", "reason", "check_failures", "critic_findings", "arbitration", "evidence_passages",
           "decision_letter", "decision_tag", "decision_reason", "reviewer"]
REVIEWER_COLUMNS = ("decision_letter", "decision_tag", "decision_reason", "reviewer")


class ReviewError(Exception):
    pass


# --------------------------------------------------------------------------- overrides
def load_overrides(path: str | Path) -> list[dict]:
    p = Path(path)
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()] if p.exists() else []


def overrides_for(rec: Record, overrides: list[dict]) -> dict[str, dict]:
    """The latest override per dimension for this record (model-specific or `all`)."""
    out: dict[str, dict] = {}
    for o in overrides:
        if o["cve"] == rec.cve and o["model"] in ("all", rec.model):
            out[o["dimension"]] = o
    return out


def apply_overrides(rec: Record, overrides: list[dict]) -> list[str]:
    """Write reviewer decisions into the record. Returns the overridden dimensions."""
    mine = overrides_for(rec, overrides)
    for dim, o in mine.items():
        cell = getattr(rec, dim)
        cell.letter, cell.source, cell.confidence = o["letter"], "review", "High"
        cell.reason = f"[review override by {o['reviewer']} on {o['date']}] {o['reason']}"
        if dim == "MS" and o.get("tag"):
            cell.ms_tag = o["tag"]
        if dim == "PAD":
            cell.depth_unknown = False
        if dim == "AS":
            cell.as_unknown = False
    return list(mine)


# --------------------------------------------------------------------------- settling a record
def review_reasons(rec: Record, cfg: Config, overridden: list[str]) -> list[str]:
    """`<dimension>:<reason code>` for everything still open on a record."""
    out: list[str] = []
    for d in DIMS:
        if d in overridden:
            continue  # a reviewer has decided this cell
        codes = []
        if not getattr(rec, d).letter or any(f["dim"] == d and f["check"] in INVALIDATING_CHECKS for f in rec.check_failures):
            codes.append("invalid-label")
        if any(a["dimension"] == d and not a["resolved"] for a in rec.arbitration):
            codes.append("unresolved-dispute")
        if rec.missing_evidence:
            codes.append("missing-evidence")
        if d == "MS" and cfg.review.rule1_confirm and any(a.get("rule") == "rule1" for a in rec.rule_adjustments):
            codes.append("rule1-confirm")
        if any(f.get("dimension") == d and str(f.get("effect", "")).startswith("queued") for f in rec.critic_findings):
            codes.append("critic-finding")
        out += [f"{d}:{c}" for c in codes]
    out += [r for r in rec.review_reasons if r.endswith(":evidence-changed") and r not in out]
    return out


def finalize(rec: Record, cfg: Config, overrides: Optional[list[dict]] = None) -> Record:
    """Overrides -> label status -> review reasons -> score -> status. Safe to call again at any time."""
    if rec.status in ("failed", "rejected"):
        rec.hscore, rec.vector = None, None
        return rec
    overridden = apply_overrides(rec, overrides or [])
    rec.check_failures = [f for f in rec.check_failures if f["dim"] not in overridden]
    apply_label_status(rec)
    rec.review_reasons = review_reasons(rec, cfg, overridden)
    rec.status = "review" if rec.review_reasons else "ok"
    apply_score(rec, cfg)
    if any(r.endswith(":invalid-label") for r in rec.review_reasons):
        rec.hscore, rec.vector = None, None  # no composite score for an invalid label
    return rec


# --------------------------------------------------------------------------- export
def queue_rows(records: list[Record], evidence: dict[str, Evidence]) -> list[dict]:
    rows = []
    for rec in records:
        by_dim: dict[str, list[str]] = {}
        for r in rec.review_reasons:
            d, code = r.split(":", 1)
            by_dim.setdefault(d, []).append(code)
        ev = evidence.get(rec.cve)
        pmap = passage_map(ev) if ev else {}
        for d in DIMS:
            if d not in by_dim:
                continue
            cell = getattr(rec, d)
            shown = []
            for pid in dict.fromkeys([cell.passage_id.strip("[] "), getattr(cell, "location_passage_id", "").strip("[] "), "P1"]):
                if pid in pmap:
                    p = pmap[pid]
                    shown.append(f"[{pid}] {p.url}\n{p.text[:1500]}{' [...]' if len(p.text) > 1500 else ''}")
            refs = [f"{r.id} {r.url} ({'readable' if r.page.readable else 'UNREADABLE: ' + r.page.unreadable_reason})"
                    for r in (ev.references if ev else [])]
            rows.append({
                "cve": rec.cve, "model": rec.model, "dimension": d, "reason_code": ", ".join(by_dim[d]),
                "current_letter": cell.letter, "current_tag": getattr(cell, "ms_tag", ""), "confidence": cell.confidence,
                "label_status": cell.label_status, "passage_id": cell.passage_id, "quote": cell.quote, "reason": cell.reason,
                "check_failures": "\n".join(f"{f['check']}: {f['message']}" for f in rec.check_failures if f["dim"] == d),
                "critic_findings": "\n".join(
                    f"round {f.get('round')} {f['pattern_id']} ({f.get('source')}) -> {f.get('recommended_letter')}: "
                    f"{f.get('explanation', '')} [effect: {f.get('effect', 'none')}]"
                    + ("" if f.get("valid") else f" [discarded: {f.get('discard_reason')}]")
                    for f in rec.critic_findings if f.get("dimension") == d and f.get("source") != "code"),
                "arbitration": "\n".join(f"{a['decision'] or 'failed'} (confident: {a['confident']}): {a['reason']}"
                                         for a in rec.arbitration if a["dimension"] == d),
                "evidence_passages": "\n\n".join(shown) + ("\n\nReferences:\n" + "\n".join(refs) if refs else ""),
                "decision_letter": "", "decision_tag": "", "decision_reason": "", "reviewer": ""})
    return rows


def export_queue(records: list[Record], evidence: dict[str, Evidence], path: str | Path) -> int:
    rows = queue_rows(records, evidence)
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Review queue"
    ws.append(COLUMNS)
    for c in ws[1]:
        c.font = Font(bold=True)
    for r in rows:
        ws.append([r[c] for c in COLUMNS])
    widths = {"quote": 50, "reason": 60, "evidence_passages": 90, "critic_findings": 50, "check_failures": 50,
              "arbitration": 40, "decision_reason": 50}
    for i, c in enumerate(COLUMNS, 1):
        ws.column_dimensions[openpyxl.utils.get_column_letter(i)].width = widths.get(c, 16)
    for row in ws.iter_rows(min_row=2):
        for c in row:
            c.alignment = Alignment(wrap_text=True, vertical="top")
    ws.freeze_panes = "E2"
    help_ws = wb.create_sheet("How to fill in")
    for line in ("Fill in decision_letter, decision_reason and reviewer for each row you decide. Leave a row blank to skip it.",
                 "decision_letter: PAD T/E/S; ES T/D/W/A; HL V/F/H; AS I/P/A/C; MS F/P/M/U.",
                 "decision_tag: for MS only, the scenario tag; required when the current tag does not belong to your letter.",
                 "MS tags: " + "; ".join(f"{k}: {', '.join(v)}" for k, v in MS_TAGS.items()),
                 "To apply your decision to every model's result for the CVE, change the model cell to: all",
                 "A decision is final: no later run or refresh overwrites it."):
        help_ws.append([line])
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    wb.save(path)
    return len(rows)


# --------------------------------------------------------------------------- import
def read_decisions(path: str | Path, known: dict[tuple[str, str], Record]) -> list[dict]:
    """Validate a filled-in queue file. Returns override entries; raises ReviewError listing every problem."""
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    ws = wb["Review queue"]
    rows = ws.iter_rows(values_only=True)
    header = [str(h or "") for h in next(rows)]
    missing = [c for c in ("cve", "model", "dimension", *REVIEWER_COLUMNS) if c not in header]
    if missing:
        raise ReviewError(f"review file lacks column(s): {missing}")
    idx = {c: header.index(c) for c in header}
    cell = lambda r, c: "" if r[idx[c]] is None else str(r[idx[c]]).strip()  # noqa: E731
    out, problems = [], []
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for n, r in enumerate(rows, start=2):
        if not r or not cell(r, "decision_letter"):
            continue
        cve, model, dim, letter, tag = cell(r, "cve"), cell(r, "model"), cell(r, "dimension"), cell(r, "decision_letter"), cell(r, "decision_tag")
        where = f"row {n} ({cve} {dim})"
        if dim not in DIMS or letter not in LETTERS.get(dim, ()):
            problems.append(f"{where}: {letter!r} is not a valid {dim} letter")
            continue
        if not cell(r, "decision_reason") or not cell(r, "reviewer"):
            problems.append(f"{where}: decision_reason and reviewer are required")
            continue
        targets = [rec for (c, m), rec in known.items() if c == cve and (model == "all" or m == model)]
        if not targets:
            problems.append(f"{where}: no stored result for model {model!r}")
            continue
        if dim == "MS":
            current = targets[0].MS.ms_tag
            if tag and tag not in MS_TAGS[letter]:
                problems.append(f"{where}: tag {tag!r} does not belong to MS = {letter} ({', '.join(MS_TAGS[letter])})")
                continue
            if not tag and current not in MS_TAGS[letter]:
                problems.append(f"{where}: MS = {letter} needs a decision_tag ({', '.join(MS_TAGS[letter])})")
                continue
        elif tag:
            problems.append(f"{where}: decision_tag is for MS rows only")
            continue
        out.append({"cve": cve, "model": model, "dimension": dim, "letter": letter, "tag": tag,
                    "reason": cell(r, "decision_reason"), "reviewer": cell(r, "reviewer"), "date": today})
    wb.close()
    if problems:
        raise ReviewError("review file not imported:\n  " + "\n  ".join(problems))
    return out


def append_overrides(entries: list[dict], path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        for e in entries:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
