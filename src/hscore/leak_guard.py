"""Leak guard, run on every model call (spec 6.10), scoped by prompt part.

A prompt is a list of messages whose content is a list of typed parts:

  strict parts   system, rubric, instruction, fewshot_output
                 (few-shot outputs = the sheet's labels, quotes and reasons)
                 -> ANY eval CVE ID fails the call. Text from the sheet's
                    never-read columns or the v0.4 tab also fails the call.
  fewshot_input  the tuning CVEs' fetched evidence
                 -> eval CVE IDs are masked, and each masking is logged.
  target_evidence the target CVE's own evidence
                 -> left untouched; other eval CVE IDs it mentions are logged.

Evidence parts are built by code from fetched web pages only, never from the
sheet, so sheet text found there is a quotation of public text: it is logged,
not blocked.

Forbidden sheet text is matched as normalised fragments (sentences / lines of
at least MIN_FRAGMENT characters). A fragment that also occurs word for word
in material that IS allowed in prompts (the v2 rubric, the sheet's input
columns, the tuning labels) is not treated as a leak.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable, Optional

from . import reference_sheet as rs

MIN_FRAGMENT = 40
MASK = "[other-CVE]"
STRICT_KINDS = ("system", "rubric", "instruction", "fewshot_output")
MASKED_KINDS = ("fewshot_input",)
LOGGED_KINDS = ("target_evidence",)
ALL_KINDS = STRICT_KINDS + MASKED_KINDS + LOGGED_KINDS

_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_SPLIT = re.compile(r"\n+|(?<=[.;!?])\s+")
_WS = re.compile(r"\s+")


class LeakError(Exception):
    pass


def part(kind: str, text: str) -> dict:
    """One typed piece of a prompt."""
    if kind not in ALL_KINDS:
        raise ValueError(f"unknown prompt part kind {kind!r}; expected one of {ALL_KINDS}")
    return {"kind": kind, "text": text}


def normalise(text: str) -> str:
    return _WS.sub(" ", text).strip().lower()


def fragments(text: str) -> set[str]:
    return {f for f in (normalise(p) for p in _SPLIT.split(text)) if len(f) >= MIN_FRAGMENT}


def _parts_of(message: dict) -> list[dict]:
    """A message's parts. Plain string content is treated as a strict 'system' part."""
    if "parts" in message:
        for p in message["parts"]:
            if p.get("kind") not in ALL_KINDS:
                raise ValueError(f"unknown prompt part kind {p.get('kind')!r}")
        return message["parts"]
    return [part("system", str(message.get("content", "")))]


class LeakGuard:
    def __init__(self, eval_ids: Iterable[str], forbidden_fragments: Iterable[str] = ()):
        self.eval_ids = {i.upper() for i in eval_ids}
        self.forbidden = set(forbidden_fragments)

    @classmethod
    def from_sources(cls, sheet_path: str | Path, rubric_text: str,
                     tuning_count: int = 21, eval_count: int = 85) -> "LeakGuard":
        refs = rs.load_reference(sheet_path, tuning_count, eval_count)
        allowed_parts = [rubric_text]
        for c in refs:
            allowed_parts.extend(c.inputs.values())
            if c.set == "tuning":
                for lab in c.labels.values():
                    allowed_parts.extend((lab.quote, lab.reason))
        allowed = normalise("\n".join(allowed_parts))
        forbidden: set[str] = set()
        for t in rs.load_forbidden_text(sheet_path):
            forbidden |= {f for f in fragments(t) if f not in allowed}
        return cls(rs.eval_ids(refs), forbidden)

    # ---- building blocks ------------------------------------------------------
    def eval_ids_in(self, text: str) -> list[str]:
        return sorted({m.upper() for m in _CVE.findall(text)} & self.eval_ids)

    def forbidden_in(self, text: str) -> list[str]:
        norm = normalise(text)
        return [f for f in sorted(self.forbidden) if f in norm]

    def mask(self, text: str) -> tuple[str, dict[str, int]]:
        """Replace every eval CVE ID with MASK. Returns (text, {id: occurrences})."""
        counts: dict[str, int] = {}

        def sub(m):
            cid = m.group(0).upper()
            if cid in self.eval_ids:
                counts[cid] = counts.get(cid, 0) + 1
                return MASK
            return m.group(0)
        return _CVE.sub(sub, text), counts

    # ---- strict whole-text check (rubric, standalone strings) -------------------
    def violations(self, text: str, target_cve: Optional[str] = None) -> list[str]:
        target = (target_cve or "").upper()
        out = [f"eval CVE ID in prompt: {i}" for i in self.eval_ids_in(text) if i != target]
        out += [f"forbidden sheet text in prompt: {f[:80]!r}" for f in self.forbidden_in(text)]
        return out

    def check(self, text: str, target_cve: Optional[str] = None) -> None:
        v = self.violations(text, target_cve)
        if v:
            raise LeakError(f"leak guard blocked the call ({len(v)} violation(s)): " + "; ".join(v[:5]))

    # ---- the per-call entry point -------------------------------------------------
    def process(self, messages: list[dict], target_cve: Optional[str] = None) -> tuple[list[dict], list[dict]]:
        """Apply the per-part rules. Returns (plain chat messages, log events).

        Raises LeakError if a strict part holds an eval CVE ID or forbidden sheet text.
        Events: {"event": masked|mentioned|sheet-text-in-evidence, "part": kind, "id"/"fragment", "count"}.
        """
        target = (target_cve or "").upper()
        out, events, problems = [], [], []
        for msg in messages:
            texts = []
            for p in _parts_of(msg):
                kind, text = p["kind"], p["text"]
                if kind in STRICT_KINDS:
                    problems += [f"eval CVE ID {i} in {kind} part" for i in self.eval_ids_in(text)]
                    problems += [f"forbidden sheet text in {kind} part: {f[:80]!r}" for f in self.forbidden_in(text)]
                elif kind in MASKED_KINDS:
                    text, counts = self.mask(text)
                    events += [{"event": "masked", "part": kind, "id": i, "count": n} for i, n in sorted(counts.items())]
                else:  # the target's own evidence: untouched
                    found = [m.upper() for m in _CVE.findall(text)]
                    events += [{"event": "mentioned", "part": kind, "id": i, "count": found.count(i)}
                               for i in self.eval_ids_in(text) if i != target]
                if kind not in STRICT_KINDS:
                    events += [{"event": "sheet-text-in-evidence", "part": kind, "fragment": f[:120], "count": 1}
                               for f in self.forbidden_in(text)]
                texts.append(text)
            out.append({"role": msg["role"], "content": "\n\n".join(t for t in texts if t)})
        if problems:
            raise LeakError(f"leak guard blocked the call ({len(problems)} violation(s)): " + "; ".join(problems[:5]))
        return out, events


def messages_text(messages: list[dict]) -> str:
    return "\n".join("\n\n".join(p["text"] for p in _parts_of(m)) for m in messages)
