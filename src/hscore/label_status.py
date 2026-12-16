"""Label status (code, spec 6.8). Models never set it.

  computed-default  PAD depth_unknown; MS tag unknown; AS as_unknown
  unconfirmed       MS tag unversioned, rollout-unverified or no-response;
                    ES source_unread (when an unread reference limited the level) or w_vendor_asserted
  verified          everything else, including a reviewer override
"""
from __future__ import annotations

from .schema import DIMS, Record

UNCONFIRMED_MS_TAGS = ("unversioned", "rollout-unverified", "no-response")


def cell_status(dim: str, cell, reference_table: list[dict]) -> str:
    if not cell.letter:
        return ""
    if cell.source == "review":
        return "verified"
    if dim == "PAD" and cell.depth_unknown:
        return "computed-default"
    if dim == "AS" and cell.as_unknown:
        return "computed-default"
    if dim == "MS":
        if cell.ms_tag == "unknown":
            return "computed-default"
        if cell.ms_tag in UNCONFIRMED_MS_TAGS:
            return "unconfirmed"
    if dim == "ES":
        unread = any(r.get("category") == "source-unread" for r in reference_table)
        if cell.w_vendor_asserted or (cell.source_unread and unread and cell.letter != "A"):
            return "unconfirmed"
    return "verified"


def apply_label_status(rec: Record) -> Record:
    for d in DIMS:
        cell = getattr(rec, d)
        cell.label_status = cell_status(d, cell, rec.reference_table)
    return rec
