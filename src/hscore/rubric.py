"""Loads the frozen rubric verbatim and splits it by its `##` headings.

Nothing here edits, summarises or reorders rubric text. Joining every section
in order reproduces the file byte for byte.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from .schema import DIMS

# General sections every agent receives (spec 6.2), matched on the heading text.
GENERAL_HEADINGS = (
    "The one principle that resolves most disputes",
    "The score",
    "Label status",
    "Scoring discipline",
    "Quick reference",
)
_DIM_HEADING = re.compile(r"\((PAD|ES|HL|AS|MS)\)")
_VERSION = re.compile(r"Version (\d+\.\d+), frozen (\d{4}-\d{2}-\d{2})")


class RubricError(Exception):
    pass


@dataclass(frozen=True)
class Section:
    heading: str  # "" for the preamble
    text: str  # verbatim, including the heading line


@dataclass(frozen=True)
class Rubric:
    text: str
    sha256: str
    version: str
    frozen_date: str
    sections: tuple[Section, ...]

    def _find(self, heading_prefix: str) -> Section:
        hits = [s for s in self.sections if s.heading.startswith(heading_prefix)]
        if len(hits) != 1:
            raise RubricError(f"expected one rubric section starting {heading_prefix!r}, found {len(hits)}")
        return hits[0]

    def general(self) -> str:
        """The general sections, verbatim, in the order they appear in the rubric."""
        wanted = {self._find(h).heading for h in GENERAL_HEADINGS}
        return "".join(s.text for s in self.sections if s.heading in wanted)

    def dimension(self, dim: str) -> str:
        """The full section for one dimension, verbatim."""
        if dim not in DIMS:
            raise RubricError(f"unknown dimension {dim!r}")
        hits = [s for s in self.sections if (m := _DIM_HEADING.search(s.heading)) and m.group(1) == dim]
        if len(hits) != 1:
            raise RubricError(f"expected one rubric section for {dim}, found {len(hits)}")
        return hits[0].text

    def for_agent(self, dims: tuple[str, ...] | list[str]) -> str:
        """General sections plus the full section(s) for the agent's dimension(s)."""
        return self.general() + "".join(self.dimension(d) for d in dims)


def split_sections(text: str) -> tuple[Section, ...]:
    parts = re.split(r"(?m)^(?=## )", text)
    out = []
    for i, part in enumerate(parts):
        if i == 0 and not part.startswith("## "):
            out.append(Section("", part))
        else:
            out.append(Section(part.splitlines()[0][3:].strip(), part))
    return tuple(out)


def load_rubric(path: str | Path, expected_version: str | None = None) -> Rubric:
    raw = Path(path).read_bytes()
    text = raw.decode("utf-8")
    sections = split_sections(text)
    if "".join(s.text for s in sections) != text:
        raise RubricError("rubric sections do not reassemble to the original text")
    m = _VERSION.search(sections[0].text)
    if not m:
        raise RubricError("rubric version line not found in the preamble")
    rubric = Rubric(text, hashlib.sha256(raw).hexdigest(), m.group(1), m.group(2), sections)
    if expected_version is not None and rubric.version != expected_version:
        raise RubricError(f"rubric is version {rubric.version}, config expects {expected_version}")
    rubric.general()  # fail early if a general section is missing
    for d in DIMS:
        rubric.dimension(d)
    return rubric
