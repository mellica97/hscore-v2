"""results.xlsx: one row per CVE (spec Phase 6): letters, H-SCORE, vector, tags, label statuses,
confidence, CVSS v3.x base score and band, review status."""
from __future__ import annotations

from pathlib import Path

import openpyxl
from openpyxl.styles import Alignment, Font

from .schema import DIMS, Record

COLUMNS = (["cve", "status", "review_reasons", "is_reference_cve", "H-SCORE", "vector",
            "cvss_v3_version", "cvss_v3_base_score", "cvss_v3_band", "cvss_v3_vector", "cvss_v4_vector"]
           + [f"{d}_{k}" for d in DIMS for k in ("letter", "scorer_only", "confidence", "label_status")]
           + ["PAD_depth_unknown", "PAD_path_scored", "ES_content_type", "ES_source_unread", "ES_w_vendor_asserted",
              "ES_capec_context", "ES_pointers", "HL_root_unpatchable", "AS_as_unknown", "AS_as_evidence", "MS_ms_tag",
              "MS_root_unpatchable", "MS_new_device_fix", "critic_mode", "critic_findings_queued", "model",
              "temperature_used", "run_id", "snapshot_id", "rubric_sha256", "fewshot_sha256", "failure"])


def row(r: Record) -> list:
    queued = sum(1 for f in r.critic_findings if str(f.get("effect", "")).startswith("queued"))
    out = [r.cve, r.status, "; ".join(r.review_reasons), r.is_reference_cve, r.hscore, r.vector,
           r.cvss_v3.version, r.cvss_v3.base_score, r.cvss_v3.band, r.cvss_v3.vector, r.cvss_v4.vector]
    for d in DIMS:
        c = getattr(r, d)
        out += [c.letter, r.scorer_letters.get(d, ""), c.confidence, c.label_status]
    out += [r.PAD.depth_unknown, r.PAD.path_scored, r.ES.content_type, r.ES.source_unread, r.ES.w_vendor_asserted,
            r.ES.capec_context, "; ".join(r.ES.pointers), r.HL.root_unpatchable, r.AS.as_unknown, r.AS.as_evidence,
            r.MS.ms_tag, r.MS.root_unpatchable, r.MS.new_device_fix, r.critic_mode, queued, r.model,
            str(r.temperature_used), r.run_id, r.snapshot_id, r.rubric_sha256, r.fewshot_sha256, r.failure]
    return out


def write_xlsx(records: list[Record], path: str | Path) -> int:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Results"
    ws.append(COLUMNS)
    for c in ws[1]:
        c.font = Font(bold=True)
        c.alignment = Alignment(wrap_text=True, vertical="top")
    for r in sorted(records, key=lambda r: r.cve):
        ws.append(row(r))
    ws.freeze_panes = "B2"
    ws.auto_filter.ref = ws.dimensions
    for i, name in enumerate(COLUMNS, 1):
        ws.column_dimensions[openpyxl.utils.get_column_letter(i)].width = 30 if name in ("vector", "review_reasons",
                                                                                         "ES_pointers", "failure") else 14
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    wb.save(path)
    return len(records)
