"""Prompt building blocks: the target CVE's numbered evidence passages and their text layout.

Every evidence passage of the target CVE gets an ID ([P1], [P2], ...). Agents
return `passage_id` plus `quote`, and check C8 verifies the quote against that
passage only.

  P1            the NVD description
  then          the NVD CPE affected products (vendor:product, NVD's exact strings), when the record lists any
  then          the NVD CPE fixed versions ("up to (excluding)", NVD's exact strings), when the record gives any
  then          each excerpt of each reference, in reference order

Passage text is copied verbatim. Labels the formatter adds (for example
"GitHub repository:", "Description:", "Files (12):") are not quotable; the
fetched text after them is. Target passages use <<<TARGET Pn ... TARGET Pn>>>
delimiters, which differ from the few-shot examples' delimiters on purpose.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from .evidence import Evidence, Reference

CUT = " [passage cut here]"
SENTINEL = " \ue000 "  # a private-use character: never whitespace, never in fetched text
_KIND_PRIORITY = ("cve-id", "section", "product", "full-text")
_WS = re.compile(r"\s+")
# Labels written by the Researcher when it renders a GitHub repository as text.
_LABELS = re.compile(
    r"^(GitHub repository:|Description:|Created:[^\n]*|Files \(\d+\):|----- README -----|\(no README\)|"
    r"\.\.\. and \d+ more files|\[truncated\])", re.M)


@dataclass(frozen=True)
class Passage:
    id: str  # P1, P2, ...
    ref_id: str  # NVD, or R1, R2, ...
    url: str
    label: str
    text: str  # verbatim
    kind: str = ""
    rendered: bool = False  # a GitHub repository rendered by the Researcher (carries formatter labels)


def norm_ws(text: str) -> str:
    return _WS.sub(" ", text or "").strip()


def quotable(p: Passage) -> str:
    """The passage text a quote is checked against: whitespace-normalised. In a GitHub repository the
    Researcher rendered, its formatter labels are replaced by a separator so that a quote can neither
    contain a label nor run across one; text fetched from any other page is left as it is."""
    return norm_ws(_LABELS.sub(SENTINEL, p.text) if p.rendered else p.text)


def fixed_versions(ev: Evidence) -> list[str]:
    return sorted({f"{c.criteria.split(':')[3]}:{c.criteria.split(':')[4]} up to (excluding) {c.version_end_excluding}"
                   for c in ev.nvd.cpe if c.version_end_excluding and len(c.criteria.split(":")) > 4})


def passages(ev: Evidence) -> list[Passage]:
    """Every quotable passage of a CVE's Evidence, numbered in a fixed order."""
    out = [Passage("P1", "NVD", f"https://nvd.nist.gov/vuln/detail/{ev.cve}", "NVD description",
                   ev.nvd.description or "", "description")]
    if ev.nvd.products:
        out.append(Passage(f"P{len(out) + 1}", "NVD", out[0].url, "NVD CPE affected products (record data)",
                           "; ".join(ev.nvd.products), "cpe-products"))
    fixed = fixed_versions(ev)
    if fixed:
        out.append(Passage(f"P{len(out) + 1}", "NVD", out[0].url, "NVD CPE fixed versions (record data)",
                           "; ".join(fixed), "cpe"))
    for r in ev.references:
        for e in r.excerpts:
            out.append(Passage(f"P{len(out) + 1}", r.id, r.url, f"{r.id} excerpt, chars {e.start}-{e.end}", e.text, e.kind,
                               rendered=r.page.detail == "github-api"))
    return out


def passage_map(ev: Evidence) -> dict[str, Passage]:
    return {p.id: p for p in passages(ev)}


def _priority(kind: str) -> int:
    return min((i for i, k in enumerate(_KIND_PRIORITY) if k in kind), default=len(_KIND_PRIORITY))


def _block(p: Passage, text: Optional[str] = None) -> str:
    return f"[{p.id}] {p.label}\n<<<TARGET {p.id}\n{p.text if text is None else text}\nTARGET {p.id}>>>"


def _ref_header(r: Reference) -> str:
    p = r.page
    if p.readable:
        state = f"readable, fetched {p.fetched[:10]}" + (f", web-archive copy {p.archive_url}" if p.via_archive else "")
    else:
        state = f"UNREADABLE ({p.unreadable_reason}) on {p.fetched[:10]} -> source-unread"
    tags = f" | NVD tags (pointers only): {', '.join(r.nvd_tags)}" if r.nvd_tags else ""
    return f"[{r.id}] {r.url} | found via: {r.origin}{tags} | {state}"


def format_reference(r: Reference, ps: list[Passage], budget: Optional[int] = None) -> str:
    """One reference with its numbered passages. `budget` caps the passage characters shown."""
    lines = [_ref_header(r)]
    mine = [p for p in ps if p.ref_id == r.id]
    left = budget
    for p in (sorted(mine, key=lambda p: (_priority(p.kind), int(p.id[1:]))) if budget is not None else mine):
        text = p.text
        if left is not None:
            if left <= 0:
                lines.append(f"[{p.id}] {p.label} (not shown: passage budget used)")
                continue
            if len(text) > left:
                text = text[:left].rstrip() + CUT
            left -= len(p.text)
        lines.append(_block(p, text))
    return "\n".join(lines)


def format_facts(ev: Evidence) -> str:
    """Record-level facts: NVD, CVE record, KEV, CAPEC context and pointers. Not quotable."""
    n = ev.nvd
    out = [f"CVE: {ev.cve}",
           f"Evidence snapshot: {ev.snapshot_id} ({ev.snapshot_date})",
           f"NVD status: {n.vuln_status}; published {n.published[:10]}; last modified {n.last_modified[:10]}; "
           f"assigning CNA: {n.source_identifier or 'unknown'}"
           + (f" ({ev.cve_record.assigner})" if ev.cve_record.assigner else ""),
           "", "CVSS vectors:"]
    kind = {"nvd": "NVD", "cna": "the CVE's CNA", "other": "another party (not the CNA)"}
    out += [f"- v{c.version} {c.vector}" + (f" (base {c.base_score})" if c.base_score is not None else "")
            + f" | set by {c.source} = {kind[c.source_kind]} | from the {'NVD' if c.record == 'nvd' else 'CVE'} record"
            for c in n.cvss] or ["- none"]
    out += ["", "CWEs: " + (", ".join(c["id"] for c in n.cwes) or "none"),
            f"{ev.capec_context.get('text', 'CAPEC: none')} [context only; never sets a level]",
            "CISA KEV: " + (f"LISTED (added {ev.kev.date_added})" if ev.kev.listed else "not listed")
            + f" [catalogue {ev.kev.catalog_version}]", ""]
    out.append("Affected products (NVD CPE): " + ("see the TARGET passage 'NVD CPE affected products'" if n.products
                                                   else "none listed"))
    if ev.cve_record.affected:
        out.append("Affected products (CVE record): " + "; ".join(
            f"{a.get('vendor') or '?'} {a.get('product') or '?'}".strip() for a in ev.cve_record.affected[:20]))
    p = ev.pointers
    tagged = [r.id for r in ev.references if r.url in set(p.nvd_exploit_tagged)]
    out += ["", "Pointers (they say where to look; none of them sets a level and none is quotable):",
            f"- NVD 'Exploit' tag on: {', '.join(tagged) or 'no reference'}",
            f"- CISA SSVC Exploitation: {ev.cve_record.ssvc_exploitation or 'not set'}",
            f"- Exploit-DB entries for this CVE ID: {len(p.exploitdb)}"
            + (f" ({', '.join('EDB-' + e['id'] for e in p.exploitdb)})" if p.exploitdb else ""),
            f"- GitHub repositories about this CVE ID: {len(p.github)} kept"
            + (f" ({', '.join(g['full_name'] for g in p.github)})" if p.github else "")]
    if ev.problems:
        out += ["", "Evidence problems: " + "; ".join(ev.problems)]
    return "\n".join(out)


def format_record_passages(ps: list[Passage]) -> str:
    return "\n".join(_block(p) for p in ps if p.ref_id == "NVD")


def format_evidence(ev: Evidence, excerpt_budget: Optional[int] = None) -> str:
    """The whole Evidence as prompt text: facts, then the numbered TARGET passages.

    `excerpt_budget` = total reference-passage characters for the CVE, shared equally by the
    readable references (an unused share is not redistributed, so one reference's layout never
    depends on another's length). None shows everything.
    """
    ps = passages(ev)
    readable = [r for r in ev.references if r.page.readable]
    per_ref = None if excerpt_budget is None else max(600, excerpt_budget // max(1, len(readable)))
    refs = [format_reference(r, ps, per_ref) for r in ev.references]
    return "\n".join([
        format_facts(ev), "",
        "TARGET PASSAGES (quotes may come only from the text between <<<TARGET Pn and TARGET Pn>>> markers):",
        format_record_passages(ps), "",
        f"References ({len(ev.references)}; {len(readable)} readable):", *(refs or ["(none)"])])
