"""Fixed vocabulary of the rubric and the output record (spec section 7).

The letters, tags and statuses are fixed by rubric v2.0. Their numeric values and
the weights are NOT here: they live only in config.yaml.
"""
from __future__ import annotations

from typing import ClassVar, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

DIMS: tuple[str, ...] = ("PAD", "ES", "HL", "AS", "MS")

LETTERS: dict[str, tuple[str, ...]] = {
    "PAD": ("T", "E", "S"),
    "ES": ("T", "D", "W", "A"),
    "HL": ("V", "F", "H"),
    "AS": ("I", "P", "A", "C"),
    "MS": ("F", "P", "M", "U"),
}

# MS scenario tags and the letter each belongs to (consistency check C2).
MS_TAGS: dict[str, tuple[str, ...]] = {
    "F": ("direct", "upstream", "unversioned"),
    "P": ("partial-coverage", "rollout-unverified"),
    "M": ("vendor-mitigation", "not-vendor-delivered"),
    "U": ("declined", "end-of-life", "no-response", "fix-pending", "advice-only", "unknown"),
}
ALL_MS_TAGS: tuple[str, ...] = tuple(t for tags in MS_TAGS.values() for t in tags)

AS_EVIDENCE: tuple[str, ...] = ("catalog part", "multi-maker list", "second maker named", "none")

LABEL_STATUSES: tuple[str, ...] = ("verified", "unconfirmed", "computed-default")
CONFIDENCES: tuple[str, ...] = ("High", "Medium", "Low")
RECORD_STATUSES: tuple[str, ...] = ("ok", "review", "failed", "rejected")

Confidence = Literal["High", "Medium", "Low", ""]
LabelStatus = Literal["verified", "unconfirmed", "computed-default", ""]
Source = Literal["model", "review", "refresh", ""]


class _Cell(BaseModel):
    """Fields shared by every scored cell. An empty letter means 'not scored'."""

    model_config = ConfigDict(extra="forbid")
    DIM: ClassVar[str] = ""

    letter: str = ""
    passage_id: str = ""  # the evidence passage the quote comes from (P1, P2, ...)
    quote: str = ""
    reason: str = ""
    confidence: Confidence = ""
    label_status: LabelStatus = ""
    source: Source = ""

    @model_validator(mode="after")
    def _letter_in_dimension(self):
        dim = type(self).DIM
        if self.letter and self.letter not in LETTERS[dim]:
            raise ValueError(f"{dim} letter {self.letter!r} is not one of {LETTERS[dim]}")
        return self


class PADCell(_Cell):
    DIM: ClassVar[str] = "PAD"
    path_scored: str = ""
    depth_unknown: bool = False
    location_passage_id: str = ""  # the passage that states the physical action or places the interface


class ESCell(_Cell):
    DIM: ClassVar[str] = "ES"
    content_type: str = ""
    source_unread: bool = False
    w_vendor_asserted: bool = False
    capec_context: str = ""
    pointers: list[str] = Field(default_factory=list)
    attacks_reported: bool = False
    reference: str = ""  # the reference the level rests on, as the model named it
    rationale: str = ""


class HLCell(_Cell):
    DIM: ClassVar[str] = "HL"
    root_unpatchable: bool = False


class ASCell(_Cell):
    DIM: ClassVar[str] = "AS"
    as_unknown: bool = False
    as_evidence: Literal["catalog part", "multi-maker list", "second maker named", "none", ""] = ""


class MSCell(_Cell):
    DIM: ClassVar[str] = "MS"
    ms_tag: str = ""
    root_unpatchable: bool = False
    new_device_fix: bool = False
    deployed_fix_passage_id: str = ""  # a passage showing a fix reaches deployed units (needed by C10)

    @model_validator(mode="after")
    def _known_tag(self):
        if self.ms_tag and self.ms_tag not in ALL_MS_TAGS:
            raise ValueError(f"unknown MS tag {self.ms_tag!r}")
        return self


class CvssV3(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Optional[str] = None
    base_score: Optional[float] = None
    vector: Optional[str] = None
    band: Optional[str] = None


class CvssV4(BaseModel):
    model_config = ConfigDict(extra="forbid")
    vector: Optional[str] = None
    base_score: Optional[float] = None


class CvssBT(BaseModel):
    model_config = ConfigDict(extra="forbid")
    vector: Optional[str] = None
    score: Optional[float] = None


class EvidenceRef(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str
    fetched: str = ""
    sha256: str = ""
    readable: bool = False
    unreadable_reason: str = ""


class Record(BaseModel):
    """One record per CVE per model."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    cve: str
    status: Literal["ok", "review", "failed", "rejected"]
    run_id: str = ""
    model: str = ""
    temperature_used: Optional[float | str] = None  # the value sent on every call, or "default"
    temperature_requested: Optional[float] = None
    temperature_note: str = ""
    snapshot_id: str = ""
    snapshot_date: str = ""
    rubric_version: str = ""
    rubric_sha256: str = ""
    fewshot_sha256: str = ""
    cvss_v3: CvssV3 = Field(default_factory=CvssV3)
    cvss_v4: CvssV4 = Field(default_factory=CvssV4)
    PAD: PADCell = Field(default_factory=PADCell)
    ES: ESCell = Field(default_factory=ESCell)
    HL: HLCell = Field(default_factory=HLCell)
    AS: ASCell = Field(default_factory=ASCell)
    MS: MSCell = Field(default_factory=MSCell)
    hscore: Optional[float] = None
    vector: Optional[str] = None
    cvss_bt: CvssBT = Field(default_factory=CvssBT)
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    critic_findings: list[dict] = Field(default_factory=list)
    arbitration: list[dict] = Field(default_factory=list)
    review_reasons: list[str] = Field(default_factory=list)
    cost_usd: float = 0.0
    is_reference_cve: bool = False
    missing_evidence: bool = False  # no description, or no readable reference
    failure: str = ""
    reference_table: list[dict] = Field(default_factory=list)  # the Reference reader's row per reference
    rule_adjustments: list[dict] = Field(default_factory=list)  # changes made by the deterministic lookups
    check_failures: list[dict] = Field(default_factory=list)  # C1-C10 failures on the merged labels
    rescored: list[dict] = Field(default_factory=list)  # dimensions re-scored once after a finding
    critic_mode: str = ""  # rescore | advisory
    scorer_letters: dict[str, str] = Field(default_factory=dict)  # after the scorers and code rules, before the critic
    final_letters: dict[str, str] = Field(default_factory=dict)  # the letters this record reports
    refresh_history: list[dict] = Field(default_factory=list)  # one entry per refresh that changed this record (refresh.py)

    def letters(self) -> dict[str, str]:
        return {d: getattr(self, d).letter for d in DIMS}
