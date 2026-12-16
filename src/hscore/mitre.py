"""CWE 4.20 / CAPEC 3.9 data for the CAPEC context annotation ONLY.

The annotation never sets an ES level. Roll-up, as the rubric's ES section
describes it:
  - if the CWE has no CAPEC mapping, walk up its ChildOf parents in the CWE
    Research View (view 1000) to the nearest ancestor that has one;
  - never take the mapping from a Pillar;
  - use the strongest result across all listed CWEs.
When two ancestors at the same distance both have a mapping, the one on the
primary-parent chain is used; if that does not decide it, the stronger one.
"""
from __future__ import annotations

import hashlib
import json
import re
import zipfile
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from lxml import etree

from .config import Config

RESEARCH_VIEW = "1000"
RANK = {"High": 3, "Medium": 2, "Low": 1}


class MitreError(Exception):
    pass


def _local(e) -> str:
    return etree.QName(e).localname if isinstance(e.tag, str) else ""


@dataclass(frozen=True)
class Mitre:
    cwe_version: str
    capec_version: str
    names: dict  # cwe id -> name
    abstraction: dict  # cwe id -> Pillar/Class/Base/Variant/Compound
    parents: dict  # cwe id -> [(parent id, is_primary)]
    capecs: dict  # cwe id -> sorted [capec id] (non-deprecated)
    likelihood: dict  # capec id -> High/Medium/Low/None

    def direct(self, cwe: str) -> tuple[str | None, list[str]]:
        """Strongest likelihood among the CAPECs mapped directly to this CWE."""
        ids = [c for c in self.capecs.get(cwe, []) if self.likelihood.get(c)]
        if not ids:
            return None, []
        best = max(RANK[self.likelihood[c]] for c in ids)
        return next(k for k, v in RANK.items() if v == best), ids

    def rollup(self, cwe: str) -> dict:
        """{'cwe', 'likelihood', 'mapped_cwe', 'via': direct|roll-up|none, 'capec_ids'}"""
        cwe = str(cwe)
        out = {"cwe": cwe, "name": self.names.get(cwe, ""), "likelihood": None,
               "mapped_cwe": None, "via": "none", "capec_ids": []}
        level: list[tuple[str, bool]] = [(cwe, True)]
        seen = {cwe}
        while level:
            cands = []
            for node, primary in level:
                if self.abstraction.get(node) == "Pillar":
                    continue
                lik, ids = self.direct(node)
                if lik:
                    cands.append((primary, RANK[lik], node, lik, ids))
            if cands:
                primary, _, node, lik, ids = sorted(cands, key=lambda c: (not c[0], -c[1], int(c[2])))[0]
                out.update(likelihood=lik, mapped_cwe=node, capec_ids=ids,
                           via="direct" if node == cwe else "roll-up")
                return out
            nxt = []
            for node, primary in level:
                for parent, is_primary in self.parents.get(node, []):
                    if parent not in seen:
                        seen.add(parent)
                        nxt.append((parent, primary and is_primary))
            level = nxt
        return out

    def capec_context(self, cwe_ids: list[str]) -> dict:
        """Context annotation for a CVE's CWEs: strongest result across all of them."""
        per = []
        for raw in cwe_ids:
            m = re.fullmatch(r"(?:CWE-)?(\d+)", str(raw).strip())
            if not m:
                per.append({"cwe": str(raw), "name": "", "likelihood": None, "mapped_cwe": None,
                            "via": "none", "capec_ids": []})
                continue
            per.append(self.rollup(m.group(1)))
        ranked = [p for p in per if p["likelihood"]]
        strongest = max(ranked, key=lambda p: RANK[p["likelihood"]])["likelihood"] if ranked else None
        bits = []
        for p in per:
            label = p["cwe"] if not p["cwe"].isdigit() else f"CWE-{p['cwe']}"
            if p["via"] == "direct":
                bits.append(f"{label} direct: {p['likelihood']}")
            elif p["via"] == "roll-up":
                bits.append(f"{label} via CWE-{p['mapped_cwe']}: {p['likelihood']}")
            else:
                bits.append(f"{label}: no usable mapping")
        text = f"CAPEC: {strongest or 'none'}" + (f" ({'; '.join(bits)})" if bits else " (no CWE listed)")
        return {"strongest": strongest, "text": text, "per_cwe": per,
                "cwe_version": self.cwe_version, "capec_version": self.capec_version,
                "note": "context only; never sets the ES level"}


def _verify(path: Path, sources: dict) -> bytes:
    data = path.read_bytes()
    rec = sources.get(path.name)
    if rec and hashlib.sha256(data).hexdigest() != rec["sha256"]:
        raise MitreError(f"{path.name}: SHA-256 does not match data/mitre/SOURCES.json")
    return data


@lru_cache(maxsize=2)
def _load(cwe_file: str, capec_file: str, cwe_version: str, capec_version: str) -> Mitre:
    cwe_path, capec_path = Path(cwe_file), Path(capec_file)
    src_file = cwe_path.parent / "SOURCES.json"
    sources = json.loads(src_file.read_text()) if src_file.exists() else {}
    with zipfile.ZipFile(cwe_path) as z:
        _verify(cwe_path, sources)
        cwe_root = etree.fromstring(z.read(z.namelist()[0]))
    capec_root = etree.fromstring(_verify(capec_path, sources))
    if cwe_root.get("Version") != cwe_version:
        raise MitreError(f"CWE file is version {cwe_root.get('Version')}, expected {cwe_version}")
    if capec_root.get("Version") != capec_version:
        raise MitreError(f"CAPEC file is version {capec_root.get('Version')}, expected {capec_version}")

    names, abstraction, parents, capecs = {}, {}, {}, {}
    for w in cwe_root.iter():
        if _local(w) != "Weakness":
            continue
        cid = w.get("ID")
        names[cid], abstraction[cid] = w.get("Name", ""), w.get("Abstraction", "")
        ps = []
        for r in w.iter():
            if _local(r) == "Related_Weakness" and r.get("Nature") == "ChildOf" and r.get("View_ID") == RESEARCH_VIEW:
                ps.append((r.get("CWE_ID"), r.get("Ordinal") == "Primary"))
            elif _local(r) == "Related_Attack_Pattern":
                capecs.setdefault(cid, set()).add(r.get("CAPEC_ID"))
        parents[cid] = ps

    likelihood = {}
    for a in capec_root.iter():
        if _local(a) != "Attack_Pattern" or a.get("Status") == "Deprecated":
            continue
        aid = a.get("ID")
        lik = [c.text.strip() for c in a if _local(c) == "Likelihood_Of_Attack" and c.text]
        likelihood[aid] = lik[0] if lik and lik[0] in RANK else None
        for r in a.iter():
            if _local(r) == "Related_Weakness":
                capecs.setdefault(r.get("CWE_ID"), set()).add(aid)
    capecs = {k: sorted((c for c in v if c in likelihood), key=int) for k, v in capecs.items()}
    return Mitre(cwe_version, capec_version, names, abstraction, parents, capecs, likelihood)


def load_mitre(cfg: Config) -> Mitre:
    return _load(str(cfg.path(cfg.mitre.cwe.file)), str(cfg.path(cfg.mitre.capec.file)),
                 cfg.mitre.cwe.version, cfg.mitre.capec.version)
