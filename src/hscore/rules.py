"""Deterministic rules (spec 6.5): the ES lookups and the consistency checks C1-C8.

Lookups settle only what the rubric says is a lookup: CISA KEV and the product
vendor's own CVSS E: value. The NVD Exploit tag, SSVC, third-party E: values
and CAPEC never set a level here or anywhere else.
"""
from __future__ import annotations

import re
from typing import Optional

from .config import Config
from .evidence import Evidence
from .prompts import Passage, norm_ws, passage_map, quotable
from .schema import MS_TAGS

ES_ORDER = {"T": 0, "D": 1, "W": 2, "A": 3}
ES_NAME = {"T": "Theoretical", "D": "Demonstrated", "W": "Weaponized", "A": "Active"}
CAT_3A = "released-exploit-code-or-tool"
CAT_3B = "numbered-procedure-logical-attack"
CAT_6A = "demonstration-on-named-product"
CAT_6B = "reproducer-or-crash-input"
READER_CATEGORIES = (
    CAT_3A, CAT_3B, CAT_6A, CAT_6B, "partial-replication-steps", "scanner-or-enumerator",
    "descriptive-analysis-only", "demonstration-on-different-product", "vendor-statement",
    "crash-report-without-reproducer", "source-unread")
_WS = re.compile(r"\s+")
_RECALL = re.compile(r"recall|replac|exchange program|swap program|return (the|your|affected)|\bRMA\b", re.I)
_ES_REASON = re.compile(r"^ES:\s*[^|]+\|\s*.+\|\s*.+->\s*(Theoretical|Demonstrated|Weaponized|Active)\b", re.S)


_TYPO = str.maketrans({"\u2018": "'", "\u2019": "'", "\u201a": "'", "\u2032": "'", "\u201c": '"', "\u201d": '"',
                       "\u201e": '"', "\u2033": '"', "\u2013": "-", "\u2014": "-", "\u2011": "-", "\u00ad": ""})
_LINE_HYPHEN = re.compile(r"(\w)- (?=\w)")


def _typo(text: str) -> str:
    """Typographic quote marks and dashes as their plain forms (the words themselves are untouched)."""
    return text.translate(_TYPO)


def quote_in(quote: str, haystack_norm: str) -> bool:
    """Word for word after normalising whitespace and typographic quote marks / dashes.

    A hyphen at a line break in extracted PDF text ("de- capping") is accepted either joined
    ("decapping") or kept ("de-capping"); nothing else about the wording may differ."""
    q = _typo(norm_ws(quote)).strip("\"' ")
    if not q:
        return False
    hay = _typo(haystack_norm)
    return q in hay or q in _LINE_HYPHEN.sub(r"\1", hay) or q in _LINE_HYPHEN.sub(r"\1-", hay)


def quote_in_passage(quote: str, passage_id: str, pmap: dict[str, Passage]) -> tuple[bool, str]:
    """(ok, why not). The quote must be in the passage it names; formatter labels are not quotable."""
    pid = (passage_id or "").strip().strip("[]")
    if pid not in pmap:
        return False, f"passage_id {passage_id!r} is not a passage of this CVE"
    if quote_in(quote, quotable(pmap[pid])):
        return True, ""
    elsewhere = [k for k, p in pmap.items() if quote_in(quote, quotable(p))]
    hint = f" (the text is in {', '.join(elsewhere[:3])})" if elsewhere else ""
    return False, f"quote is not word for word in passage {pid}{hint}: {norm_ws(quote)[:140]!r}"


# --------------------------------------------------------------------------- lookups
def is_third_party(source: str, cfg: Config) -> bool:
    s = (source or "").lower()
    return any(t.lower() in s for t in cfg.third_party_cnas)


def vendor_assertions(ev: Evidence, cfg: Config) -> list[dict]:
    """CVSS E: / RL: values, each marked as the product vendor's own or a third party's (pointer only)."""
    out = []
    for c in ev.nvd.cvss:
        if not (c.exploit_maturity or c.remediation_level):
            continue
        vendor = c.source_kind == "cna" and not is_third_party(c.source, cfg) \
            and not is_third_party(ev.cve_record.assigner, cfg) and not is_third_party(ev.nvd.source_identifier, cfg)
        out.append({"version": c.version, "E": c.exploit_maturity, "RL": c.remediation_level, "source": c.source,
                    "vendor_own": vendor, "vector": c.vector})
    return out


def es_lookup(ev: Evidence, cfg: Config) -> dict:
    """What the lookups alone establish: {'floor': letter|None, 'basis': str, 'vendor_e': [...], 'kev': bool,
    'active_needs_reported_attacks': bool}."""
    own = [a for a in vendor_assertions(ev, cfg) if a["vendor_own"] and a["E"]]
    floor, basis, needs_attacks = None, "", False

    def raise_to(letter, why):
        nonlocal floor, basis
        if floor is None or ES_ORDER[letter] > ES_ORDER[floor]:
            floor, basis = letter, why

    for a in own:
        v4, e = a["version"].startswith("4"), a["E"]
        if e == "P":
            raise_to("D", f"vendor CVSS v{a['version']} E:P ({a['source']})")
        elif not v4 and e in ("F", "H"):
            raise_to("W", f"vendor CVSS v{a['version']} E:{e} ({a['source']})")
        elif v4 and e == "A":
            raise_to("W", f"vendor CVSS v4.0 E:A ({a['source']}); Active only if attacks are reported")
            needs_attacks = True
    if ev.kev.listed:
        raise_to("A", f"KEV listed {ev.kev.date_added}")
    return {"floor": floor, "basis": basis, "vendor_e": own, "kev": ev.kev.listed,
            "active_needs_reported_attacks": needs_attacks,
            "third_party_e": [a for a in vendor_assertions(ev, cfg) if not a["vendor_own"] and a["E"]]}


def vendor_rl(ev: Evidence, cfg: Config) -> Optional[str]:
    """The product vendor's own CVSS RL value: a pointer for MS, never a rule."""
    own = [a["RL"] for a in vendor_assertions(ev, cfg) if a["vendor_own"] and a["RL"]]
    return own[0] if own else None


def supported_rows(rows: list[dict]) -> list[dict]:
    """Reader rows that can support a level: read, and with a quote verified against the reference."""
    return [r for r in rows if r.get("category") != "source-unread" and r.get("quote_verified")]


def apply_es_lookups(es: dict, ev: Evidence, rows: list[dict], cfg: Config) -> list[dict]:
    """Enforce the lookups on an ES cell (in place). Returns the adjustments made."""
    look = es_lookup(ev, cfg)
    adjustments = []
    if look["floor"] and ES_ORDER.get(es.get("letter"), -1) < ES_ORDER[look["floor"]]:
        old = es.get("letter")
        es["letter"] = look["floor"]
        es["quote"], es["passage_id"], es["rationale"] = "", "", look["basis"]
        if look["kev"]:
            es["content_type"], es["reference"] = "CISA KEV listing", f"CISA KEV catalogue {ev.kev.catalog_version}"
        else:
            es["content_type"], es["reference"] = "vendor CVSS E: value", "CVE record"
        es["confidence"] = "High" if look["kev"] else "Medium"
        adjustments.append({"dim": "ES", "rule": "lookup", "old": old, "new": look["floor"], "basis": look["basis"]})
    if es.get("letter") == "W" and look["floor"] == "W" and not look["kev"]:
        has_artifact = any(r["category"] in (CAT_3A, CAT_3B) for r in supported_rows(rows))
        if not has_artifact and not es.get("w_vendor_asserted"):
            es["w_vendor_asserted"] = True
            adjustments.append({"dim": "ES", "rule": "w_vendor_asserted", "old": False, "new": True, "basis": look["basis"]})
    return adjustments


# --------------------------------------------------------------------------- code-written parts of a label
def _clean(text: str) -> str:
    return norm_ws(text).replace("|", "/").replace("->", "to")


def assemble_es_reason(es: dict) -> str:
    """ES: <content type> | "<quote or artifact name>" | <reference> -> <level>  (written by code, so C7 holds)."""
    if es.get("letter") not in ES_NAME:
        return es.get("reason") or ""
    quote = _clean(es.get("quote") or "").replace('"', "'")
    rationale = _clean(es.get("rationale") or "")
    middle = quote or rationale.replace('"', "'") or "none"
    tail = f" {rationale}" if quote and rationale else ""
    return (f"ES: {_clean(es.get('content_type') or '') or 'none'} | \"{middle}\" | "
            f"{_clean(es.get('reference') or '') or 'none'} -> {ES_NAME[es['letter']]}{tail}")


_LEADING_TAGS = re.compile(r"^(\s*\[[^\]]{1,60}\]\s*)+")


def assemble_ms_reason(ms: dict) -> str:
    """[MS tag: <tag>] ... (the prefix is written by code, so C7 holds)."""
    body = _LEADING_TAGS.sub("", ms.get("reason") or "").strip()
    flags = (" [root-unpatchable]" if ms.get("root_unpatchable") else "") + (" [new-device-fix]" if ms.get("new_device_fix") else "")
    return f"[MS tag: {ms.get('ms_tag')}]{flags} {body}".strip()


def _pid(value: str) -> str:
    return (value or "").strip().strip("[]")


def apply_pad_location(pad: dict, ev: Evidence) -> list[dict]:
    """PAD E or S needs a passage that states the physical action or places the interface. Without one the
    row is depth-unknown and is computed as Transient (PAD rules 3 and 4). Returns the adjustments made."""
    if pad.get("letter") not in ("E", "S") or _pid(pad.get("location_passage_id")):
        return []
    old = pad["letter"]
    pad["letter"], pad["depth_unknown"], pad["confidence"] = "T", True, "Low"
    pad["reason"] = ("[PAD tag: depth-unknown] PAD rules 3 and 4 (set by code): the answer named no passage that states "
                     f"the physical action or places the interface, so depth is unknown and computed as Transient. "
                     f"The model had answered {old}: {norm_ws(pad.get('reason') or '')}")
    return [{"dim": "PAD", "rule": "location-required", "old": old, "new": "T",
             "basis": "no location_passage_id: depth-unknown, computed as Transient"}]


def enforce_rule1(ms: dict, hl: dict) -> list[dict]:
    """MS rule 1: an unpatchable root cannot be Fixed unless a recall or replacement programme is quoted.
    Code cannot tell Mitigated from Unremediated, so the cell becomes `unknown` (computed Unremediated)."""
    if not (ms.get("letter") == "F" and (hl.get("root_unpatchable") or ms.get("root_unpatchable"))):
        return []
    if _RECALL.search(ms.get("quote") or ""):
        return []
    ms["letter"], ms["ms_tag"], ms["confidence"] = "U", "unknown", "Low"
    ms["reason"] = ("MS rule 1 (set by code): the root cannot be patched in the field and no recall or replacement "
                    "programme is quoted, so Fixed is not allowed; remediation status not established. The model "
                    "had answered Fixed: " + _LEADING_TAGS.sub("", ms.get("reason") or "").strip())
    return [{"dim": "MS", "rule": "rule1", "old": "F", "new": "U",
             "basis": "root_unpatchable with no quoted recall or replacement programme"}]


# --------------------------------------------------------------------------- consistency checks
def run_checks(cells: dict, ev: Evidence, rows: list[dict], cfg: Config) -> list[dict]:
    """C1-C10 on the merged labels. `cells` = {dim: dict of that cell}. Returns failures
    [{check, dim, message}]; an empty list means every check passed."""
    f: list[dict] = []
    add = lambda check, dim, msg: f.append({"check": check, "dim": dim, "message": msg})  # noqa: E731
    pad, es, hl, as_, ms = (cells.get(d) or {} for d in ("PAD", "ES", "HL", "AS", "MS"))
    look = es_lookup(ev, cfg)
    ok_rows = supported_rows(rows)

    # C1
    if pad.get("depth_unknown") and pad.get("letter") != "T":
        add("C1", "PAD", f"depth_unknown requires PAD = T, got {pad.get('letter')}")
    # C2
    if ms.get("letter"):
        if ms.get("ms_tag") not in MS_TAGS.get(ms["letter"], ()):
            add("C2", "MS", f"MS tag {ms.get('ms_tag')!r} does not belong to MS = {ms['letter']} "
                            f"(allowed: {', '.join(MS_TAGS.get(ms['letter'], ()))})")
    # C3
    if (hl.get("root_unpatchable") or ms.get("root_unpatchable")) and ms.get("letter") == "F":
        if not _RECALL.search(ms.get("quote") or ""):
            add("C3", "MS", "root_unpatchable with MS = F needs a quoted recall or replacement programme (MS rule 1)")
    # C4
    if es.get("letter") == "W":
        art = [r for r in ok_rows if r["category"] in (CAT_3A, CAT_3B)]
        vendor_w = es.get("w_vendor_asserted") and look["floor"] in ("W", "A") and not look["kev"]
        if not art and not vendor_w:
            add("C4", "ES", "ES = W needs a reference classified 3a or 3b, or w_vendor_asserted with a vendor E: value")
        elif art and not vendor_w and not any(r["category"] == CAT_3A for r in art) \
                and all(r.get("side_channel_or_fi") for r in art):
            add("C4", "ES", "side-channel / fault-injection attack without a released tool (3a) caps at Demonstrated")
    if es.get("letter") == "A":
        if not (look["kev"] or (look["active_needs_reported_attacks"] and es.get("attacks_reported"))):
            add("C4", "ES", "ES = A needs a KEV listing, or vendor v4.0 E:A with reported attacks")
    # C5
    if es.get("letter") == "D":
        ok = any(r.get("result_reported") or r["category"] == CAT_6B for r in ok_rows) or look["floor"] == "D"
        if not ok:
            add("C5", "ES", "ES = D needs a reference with a reported result, a reproducer (6b), or vendor E:P")
    # C6
    if as_.get("letter") == "A" and (as_.get("as_evidence") or "none") == "none":
        add("C6", "AS", "AS = A needs as_evidence (catalog part / multi-maker list / second maker named)")
    # C7
    if es.get("letter"):
        m = _ES_REASON.match(es.get("reason") or "")
        if not m:
            add("C7", "ES", 'ES reason must be: ES: <content type> | "<quote>" | <reference> -> <level>')
        elif m.group(1) != ES_NAME[es["letter"]]:
            add("C7", "ES", f"ES reason ends in {m.group(1)} but the letter is {es['letter']}")
    if ms.get("letter") and not (ms.get("reason") or "").startswith(f"[MS tag: {ms.get('ms_tag')}]"):
        add("C7", "MS", f"MS reason must start with [MS tag: {ms.get('ms_tag')}]")
    pmap = passage_map(ev)
    # C9: PAD E or S needs a location passage, and the PAD quote must come from it
    if pad.get("letter") in ("E", "S"):
        loc = _pid(pad.get("location_passage_id"))
        if not loc:
            add("C9", "PAD", f"PAD = {pad['letter']} needs location_passage_id (the passage that states the physical "
                             "action or places the interface)")
        elif loc not in pmap:
            add("C9", "PAD", f"location_passage_id {loc!r} is not a passage of this CVE")
        elif _pid(pad.get("passage_id")) != loc:
            add("C9", "PAD", f"the PAD quote must come from the location passage {loc}, not {pad.get('passage_id') or 'none'}")
    # C10: a fix that exists only in new devices cannot make MS Fixed
    if ms.get("new_device_fix") and ms.get("letter") == "F":
        dep = _pid(ms.get("deployed_fix_passage_id"))
        if not dep or dep not in pmap:
            add("C10", "MS", "new_device_fix with MS = F needs a passage showing the fix reaches deployed units "
                             "(deployed_fix_passage_id)")
        elif _pid(ms.get("passage_id")) != dep:
            add("C10", "MS", f"with new_device_fix, the MS quote must come from the deployed-fix passage {dep}")
    # C8: every quote is word for word in the passage it names
    lookup_set = bool(look["floor"]) and es.get("letter") == look["floor"] and \
        (es.get("content_type") in ("CISA KEV listing", "vendor CVSS E: value"))
    may_be_empty = {"PAD": bool(pad.get("depth_unknown")), "ES": es.get("letter") == "T" or lookup_set, "HL": False,
                    "AS": bool(as_.get("as_unknown")), "MS": ms.get("ms_tag") == "unknown"}
    for dim, cell in (("PAD", pad), ("ES", es), ("HL", hl), ("AS", as_), ("MS", ms)):
        if not cell.get("letter"):
            continue
        q = cell.get("quote") or ""
        if not norm_ws(q):
            if not may_be_empty[dim]:
                add("C8", dim, "quote is empty")
            continue
        ok, why = quote_in_passage(q, cell.get("passage_id") or "", pmap)
        if not ok:
            add("C8", dim, why)
    return f
