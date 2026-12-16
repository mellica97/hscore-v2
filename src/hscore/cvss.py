"""CVSS helpers: severity band and reading metric values out of a vector string."""
from __future__ import annotations

from typing import Optional


def band(base_score: Optional[float]) -> Optional[str]:
    """CVSS v3.x qualitative severity band."""
    if base_score is None:
        return None
    if base_score == 0:
        return "None"
    if base_score < 4.0:
        return "Low"
    if base_score < 7.0:
        return "Medium"
    if base_score < 9.0:
        return "High"
    return "Critical"


def parse_vector(vector: Optional[str]) -> dict[str, str]:
    """'CVSS:3.1/AV:P/AC:L/.../E:P/RL:O' -> {'CVSS': '3.1', 'AV': 'P', ..., 'E': 'P', 'RL': 'O'}"""
    out: dict[str, str] = {}
    for part in (vector or "").split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def version_of(vector: Optional[str]) -> Optional[str]:
    return parse_vector(vector).get("CVSS")


def exploit_maturity(vector: Optional[str]) -> Optional[str]:
    """The E: value if the vector carries one that says something (not X / unset)."""
    e = parse_vector(vector).get("E")
    return e if e and e != "X" else None


def remediation_level(vector: Optional[str]) -> Optional[str]:
    """The v3.x RL: value if set (not X)."""
    rl = parse_vector(vector).get("RL")
    return rl if rl and rl != "X" else None
