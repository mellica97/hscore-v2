"""Score maths. Models pick letters only; this module computes every number.

H-SCORE = 10 x sum_d (w_d x s_d), rounded half-up to one decimal, using exact
decimal arithmetic so the result never depends on float rounding.
"""
from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal
from typing import Mapping, Optional

from .config import Config
from .schema import DIMS, LETTERS, Record


def letters_valid(letters: Mapping[str, str]) -> bool:
    return all(letters.get(d) in LETTERS[d] for d in DIMS)


def hscore(letters: Mapping[str, str], cfg: Config) -> Optional[float]:
    """The composite score, or None when any letter is missing or invalid."""
    if not letters_valid(letters):
        return None
    total = sum(
        Decimal(str(cfg.weights[d])) * Decimal(str(cfg.levels[d][letters[d]])) for d in DIMS
    )
    return float((total * 10).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def vector(letters: Mapping[str, str], score: Optional[float]) -> Optional[str]:
    """e.g. H-SCORE:8.6/PAD:T/ES:W/HL:H/AS:A/MS:M. None when there is no score."""
    if score is None:
        return None
    return f"H-SCORE:{score:.1f}/" + "/".join(f"{d}:{letters[d]}" for d in DIMS)


def apply_score(record: Record, cfg: Config) -> Record:
    """Set hscore and vector on a record from its letters. Failed/rejected records get none."""
    if record.status in ("failed", "rejected"):
        record.hscore, record.vector = None, None
        return record
    letters = record.letters()
    record.hscore = hscore(letters, cfg)
    record.vector = vector(letters, record.hscore)
    return record
