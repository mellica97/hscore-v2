"""The Evidence object: everything later steps may see about one CVE.

Built by the Researcher from cached material only. Every excerpt is verbatim
text from a fetched page and keeps its source URL and character offsets, so
every label can be traced back to its evidence.
"""
from __future__ import annotations

import hashlib
import json
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CvssEntry(_M):
    version: str
    vector: str
    base_score: Optional[float] = None
    base_severity: Optional[str] = None
    source: str  # as given by the record, e.g. nvd@nist.gov or a CNA / ADP name
    source_kind: str  # "nvd" | "cna" | "other"
    record: str  # "nvd" | "cve-record"
    exploit_maturity: Optional[str] = None  # E: value carried by the vector, if any
    remediation_level: Optional[str] = None  # RL: value carried by the vector, if any


class CpeMatch(_M):
    criteria: str
    vulnerable: bool = True
    version_start_including: Optional[str] = None
    version_start_excluding: Optional[str] = None
    version_end_including: Optional[str] = None
    version_end_excluding: Optional[str] = None  # the "up to (excluding)" fixed version


class NvdFacts(_M):
    description: str = ""
    vuln_status: str = ""
    published: str = ""
    last_modified: str = ""
    source_identifier: str = ""  # the CNA that assigned the CVE
    cvss: list[CvssEntry] = Field(default_factory=list)
    cvss_v3: dict = Field(default_factory=dict)  # {version, base_score, vector, band, source}
    cvss_v4: dict = Field(default_factory=dict)  # {vector, base_score, source}
    cwes: list[dict] = Field(default_factory=list)  # [{id, source}]
    cpe: list[CpeMatch] = Field(default_factory=list)
    vendors: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)


class CveRecord(_M):
    """From the CVE record itself (the CNA container plus ADP pointers)."""
    available: bool = False
    assigner: str = ""
    affected: list[dict] = Field(default_factory=list)  # [{vendor, product, versions}]
    ssvc_exploitation: Optional[str] = None  # CISA SSVC: a POINTER only, never sets a level


class Kev(_M):
    listed: bool = False
    date_added: Optional[str] = None
    catalog_version: str = ""
    catalog_date: str = ""


class Page(_M):
    url: str
    fetched: str = ""  # UTC
    http_status: Optional[int] = None
    final_url: str = ""
    content_type: str = ""
    sha256: str = ""  # of the raw bytes
    text_sha256: str = ""
    text_chars: int = 0
    readable: bool = False
    unreadable_reason: str = ""  # 404 | removed | blocked | login | empty | binary | error
    detail: str = ""
    via_archive: bool = False  # the text comes from a web-archive copy of this URL
    archive_url: str = ""
    archive_timestamp: str = ""  # YYYYMMDDhhmmss of the archive capture used
    archive_rule: str = ""  # the web-archive fallback rule that was applied (researcher.ARCHIVE_RULE)
    render_attempted: bool = False  # an "empty" page was loaded once in headless Chromium
    rendered: bool = False  # the text comes from that headless-browser render
    render_s: Optional[float] = None  # seconds the render took
    render_note: str = ""


class Excerpt(_M):
    id: str  # e.g. R3.2
    kind: str  # full-text | cve-id | product | section:<keyword> (may be combined)
    start: int  # character offsets into the page's extracted text
    end: int
    text: str  # verbatim


class Reference(_M):
    id: str  # R1, R2, ...
    url: str
    origin: str  # nvd | cve-record | github-search | exploit-db
    nvd_tags: list[str] = Field(default_factory=list)  # pointers only
    page: Page
    excerpts: list[Excerpt] = Field(default_factory=list)


class Pointers(_M):
    """Search results. A hit is evidence only after its contents are fetched (it then appears
    as a Reference with origin github-search / exploit-db) and the Reference reader classifies it."""
    github: list[dict] = Field(default_factory=list)  # repositories kept (max 5, ranked by stars)
    github_counts: dict = Field(default_factory=dict)  # found / examined / kept / skipped_* for this CVE
    github_skipped: list[dict] = Field(default_factory=list)  # with the reason
    exploitdb: list[dict] = Field(default_factory=list)
    nvd_exploit_tagged: list[str] = Field(default_factory=list)  # URLs carrying NVD's Exploit tag
    notes: list[str] = Field(default_factory=list)


class Evidence(_M):
    cve: str
    snapshot_id: str
    snapshot_date: str
    rejected: bool = False
    nvd: NvdFacts = Field(default_factory=NvdFacts)
    cve_record: CveRecord = Field(default_factory=CveRecord)
    kev: Kev = Field(default_factory=Kev)
    references: list[Reference] = Field(default_factory=list)
    pointers: Pointers = Field(default_factory=Pointers)
    capec_context: dict = Field(default_factory=dict)
    problems: list[str] = Field(default_factory=list)  # e.g. "no description", "no readable reference"
    evidence_sha256: str = ""

    def compute_hash(self) -> str:
        body = self.model_dump(mode="json", exclude={"evidence_sha256"})
        return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()

    def all_text(self) -> str:
        """Every piece of text a label may quote from."""
        parts = [self.nvd.description]
        parts += [e.text for r in self.references for e in r.excerpts]
        return "\n".join(parts)
