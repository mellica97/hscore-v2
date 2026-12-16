"""Few-shot examples, built only from the 21 tuning CVEs (spec 6.9).

Each example pairs a tuning CVE's freshly researched Evidence with the sheet's
Decision, Supporting quote and Reason. Bracketed tags in the Reason are parsed
into fields and `[was ...]` notes are removed. The sheet is never edited.

Example INPUT (per CVE and dimension): a short header (CVE, description, CVSS
vector, products) plus only the evidence passages that the reference quote and
reason rely on, about 1,500-2,000 characters in total.

Example QUOTE: shown only when it is word for word in the fresh Evidence, or
when a replacement in data/fewshot/quote_fixes.csv has been approved. A quote
that cites the NVD Exploit tag, a CPE string or a rater note is never shown.
Otherwise the quote field is omitted from the example.

data/fewshot/examples_v2.json is regenerated from the sheet and carries a hash;
it is never hand-edited (the loader verifies the hash).
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
from pathlib import Path
from typing import Optional

from .evidence import Evidence
from .reference_sheet import RefCVE
from .researcher import units
from .schema import ALL_MS_TAGS, AS_EVIDENCE, DIMS, LETTERS

FORMAT_VERSION = 4
INPUT_TARGET_CHARS = 1900  # header + passages
CORE_MAX = {"PAD": 8, "ES": 13, "HL": 8, "AS": 8, "MS": 13}  # MS: one example per tag; ES: every content type
FIX_COLUMNS = ["cve", "dim", "old_cell", "proposed_quote", "source_url", "basis", "approved"]

_WAS = re.compile(r"\s*\[was\b[^\]]*\]", re.I)
_BRACKET = re.compile(r"\[([^\]\[]{1,120})\]")
_WS = re.compile(r"\s+")
_ELLIPSIS = re.compile(r"\s*(?:\.\.\.|…)\s*")
_INNER = re.compile(r'"([^"]{15,})"|(?<![a-z0-9])\'([^\']{15,})\'(?![a-z0-9])', re.I)
_NOTE = re.compile(
    r"tagged exploit|\[exploit\]|exploit[- ]tag|\bcpe\b|cpe:|up to \(excluding\)|^\s*(products?|vendors?|affected):|"
    r"\bcapec\b|\bkev\b|\bcwe-\d+\s*(->|capec)|no vendor e:|\b[a-z0-9.\-]+:[a-z0-9.\\'\-]*_[a-z0-9_.\\'\-]+\b", re.I)
_STOP = set("""the a an and or of to in on for with by from is are was were be been that this which it its as at not no
can could may might will would should has have had than then also into via using use used does did such these those
their there when where while who whom whose what attacker attackers vulnerability cve rule level because only any all
some more most other one two per each""".split())


class FewshotError(Exception):
    pass


def _norm(text: str) -> str:
    text = text.replace("‘", "'").replace("’", "'").replace("“", '"').replace("”", '"')
    return _WS.sub(" ", text).strip().lower()


def is_note(quote: str) -> bool:
    """True for text that cites the NVD Exploit tag, a CPE string, KEV/CAPEC lookups or a rater label."""
    return bool(_NOTE.search(quote))


# --------------------------------------------------------------------------- tags
def parse_reason(dim: str, reason: str) -> tuple[str, dict, list[str]]:
    """(reason without [was ...] notes, tag fields, unrecognised bracket tags)."""
    clean = _WAS.sub("", reason).strip()
    fields: dict = {}
    unknown: list[str] = []
    for m in _BRACKET.finditer(clean):
        tag = m.group(1).strip()
        low = tag.lower()
        if low.startswith("pad tag:"):
            if low.split(":", 1)[1].strip() == "depth-unknown":
                fields["depth_unknown"] = True
            else:
                unknown.append(tag)
        elif low.startswith("ms tag:"):
            value = low.split(":", 1)[1].strip()
            if value in ALL_MS_TAGS:
                fields["ms_tag"] = value
            else:
                unknown.append(tag)
        elif low == "root-unpatchable":
            fields["root_unpatchable"] = True
        elif low == "new-device-fix":
            fields["new_device_fix"] = True
        elif low.startswith("as evidence:"):
            value = low.split(":", 1)[1].strip()
            if value in AS_EVIDENCE:
                fields["as_evidence"] = value
            else:
                unknown.append(tag)
        elif low in ("as-unknown", "as tag: as-unknown"):
            fields["as_unknown"] = True
        elif low.startswith("source-unread"):
            fields["source_unread"] = True
        elif low.startswith("capec:"):
            fields["capec_context"] = "CAPEC: " + tag.split(":", 1)[1].strip()
        elif low == "w-vendor-asserted":
            fields["w_vendor_asserted"] = True
        else:
            unknown.append(tag)
    if re.search(r"w-vendor-asserted", clean, re.I):
        fields["w_vendor_asserted"] = True
    if dim == "ES":
        m = re.match(r"\s*ES:\s*([^|]+)\|", clean)
        if m:
            fields["content_type"] = m.group(1).strip()
    defaults = {"PAD": {"depth_unknown": False},
                "ES": {"source_unread": False, "w_vendor_asserted": False},
                "HL": {}, "AS": {"as_unknown": False, "as_evidence": "none"},
                "MS": {"root_unpatchable": False, "new_device_fix": False}}[dim]
    return clean, {**defaults, **fields}, unknown


# --------------------------------------------------------------------------- locating text in the Evidence
def sources(ev: Evidence) -> list[dict]:
    """Every quotable text of an Evidence: the NVD description and each excerpt."""
    out = [{"id": "NVD description", "url": f"https://nvd.nist.gov/vuln/detail/{ev.cve}", "text": ev.nvd.description}]
    out += [{"id": e.id, "url": r.url, "text": e.text} for r in ev.references for e in r.excerpts]
    return out


def quotable_text(ev: Evidence) -> str:
    return "\n".join(s["text"] for s in sources(ev))


def _pattern(piece: str) -> Optional[re.Pattern]:
    toks = _norm(piece).split(" ")
    if not toks or not toks[0]:
        return None
    esc = [re.escape(t).replace("'", "['‘’]").replace('"', '["“”]') for t in toks]
    return re.compile(r"\s+".join(esc), re.I)


def locate(piece: str, srcs: list[dict]) -> Optional[dict]:
    """First place `piece` occurs word for word (whitespace, case and quote marks aside)."""
    pat = _pattern(piece)
    if pat is None:
        return None
    for s in srcs:
        m = pat.search(s["text"])
        if m:
            return {"source": s, "start": m.start(), "end": m.end()}
    return None


def _pieces(text: str) -> list[str]:
    """Passages a cell puts in quotation marks, split at '...' joins."""
    out = []
    for m in _INNER.finditer(text):
        for piece in _ELLIPSIS.split(m.group(1) or m.group(2)):
            piece = piece.strip(" .,;:")
            if len(piece) >= 12:
                out.append(piece)
    return out


def quote_status(quote: str, ev_norm: str) -> str:
    """verbatim | verbatim-in-segments | quoted-passages | partial | missing | empty (see build report)."""
    q = _norm(quote)
    if not q:
        return "empty"
    if q in ev_norm:
        return "verbatim"
    segs = [x.strip(" '\"") for x in _ELLIPSIS.split(q)]
    segs = [x for x in segs if len(x) >= 12]
    if segs and segs != [q] and all(x in ev_norm for x in segs):
        return "verbatim-in-segments"
    inner = [_norm(p) for p in _pieces(quote)]
    if inner:
        hits = sum(x in ev_norm for x in inner)
        if hits == len(inner):
            return "quoted-passages"
        if hits:
            return "partial"
    return "missing"


def _words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9][a-z0-9\-.]{3,}", text.lower()) if w not in _STOP}


def _sentence(src: dict, start: int, end: int, cap: int = 320) -> tuple[int, int]:
    """Grow a span to the sentence/line that contains it, unless that is longer than `cap`."""
    a, b = start, end
    for ua, ub in units(src["text"]):
        if ua <= start < ub:
            a = ua
        if ua < end <= ub:
            b = ub
    return (a, b) if b - a <= cap else (start, end)


def best_sentence(query: str, srcs: list[dict], hint: str = "") -> Optional[dict]:
    """The evidence sentence sharing most content words with `query`, if the match is strong enough."""
    q = _words(query)
    best = None
    for s in srcs:
        bonus = 2 if hint and any(h in s["url"].lower() for h in re.findall(r"[a-z0-9\-]{5,}\.[a-z]{2,}", hint.lower())) else 0
        for a, b in units(s["text"]):
            seg = s["text"][a:b]
            if not 30 <= len(seg) <= 400 or is_note(seg):
                continue
            w = _words(seg)
            shared = len(q & w)
            if shared >= 4 and shared / max(1, len(w)) >= 0.4:
                key = (shared + bonus, shared / len(w))
                if best is None or key > best["key"]:
                    best = {"key": key, "source": s, "start": a, "end": b}
    return best


def relied_on(old_cell: str, reason: str, ev: Evidence) -> tuple[list[dict], Optional[dict], str]:
    """(passages the cell and reason rely on, proposed verbatim quote, basis of the proposal)."""
    srcs = sources(ev)
    found: list[dict] = []
    proposal, basis = None, ""
    whole = locate(old_cell, srcs) if old_cell.strip() else None
    if whole:
        found.append(whole)
    for origin, text in (("the old cell", old_cell), ("the reason", reason)):
        for piece in _pieces(text) + ([s for s in _ELLIPSIS.split(text) if len(s.strip()) >= 20] if origin == "the old cell" and not whole else []):
            hit = locate(piece.strip(" '\""), srcs)
            if hit:
                found.append(hit)
                if proposal is None and not whole:
                    a, b = _sentence(hit["source"], hit["start"], hit["end"])
                    cand = hit["source"]["text"][a:b].strip()
                    if not is_note(cand):
                        proposal = {"source": hit["source"], "start": a, "end": b}
                        basis = f"passage quoted in {origin}, found in the Evidence"
    if not found:
        hit = best_sentence(f"{old_cell} {reason}", srcs, hint=f"{old_cell} {reason}")
        if hit:
            found.append(hit)
            if not whole:
                proposal, basis = hit, "best-matching Evidence sentence (no quoted passage located): review carefully"
    return found, proposal, basis


# --------------------------------------------------------------------------- example input
EX_OPEN = "=== EXAMPLE EVIDENCE (shortened; for calibration only; never quote from an example) ==="
EX_CLOSE = "=== END OF EXAMPLE EVIDENCE ==="


def header(ev: Evidence) -> str:
    v3 = ev.nvd.cvss_v3
    products = ", ".join(ev.nvd.products[:8]) + (f" (+{len(ev.nvd.products) - 8} more)" if len(ev.nvd.products) > 8 else "")
    return "\n".join([
        f"CVE: {ev.cve}",
        "CVSS vector: " + (f"v{v3['version']} {v3['vector']} (base {v3['base_score']})" if v3 else "none"),
        "Affected products (NVD CPE): " + (products or "none listed")])


def example_input(ev: Evidence, passages: list[dict], target_chars: int = INPUT_TARGET_CHARS,
                  max_description: int = 700) -> tuple[str, list[dict]]:
    """Header plus only the relied-on passages, widened with surrounding sentences up to the size target.

    Example passages are numbered [E1], [E2], ... and wrapped in ((( ... ))) so they cannot be mistaken
    for the target's [P1], [P2], ... passages. Returns (text, blocks); each block is
    {"id", "source_id", "start", "end"} so a quote can be tied to the block that contains it."""
    head = header(ev)
    desc = ev.nvd.description or "(no description)"
    desc_shown = desc if len(desc) <= max_description else desc[:max_description].rstrip() + " [description cut here]"
    spans: dict[str, list[list[int]]] = {}
    order: list[dict] = []
    for p in passages:
        s = p["source"]
        if s["id"] == "NVD description":
            continue  # always shown as E1
        if s["id"] not in spans:
            spans[s["id"]] = []
            order.append(s)
        a, b = _sentence(s, p["start"], p["end"], cap=600)
        spans[s["id"]].append([a, b])
    budget = max(500, target_chars - len(head) - len(desc_shown))

    def total():
        return sum(b - a for v in spans.values() for a, b in v)

    grew = True
    while grew and total() < budget * 0.85:  # widen with neighbouring sentences, one step per span per round
        grew = False
        for s in order:
            us = units(s["text"])
            for span in spans[s["id"]]:
                before = [u for u in us if u[1] <= span[0]]
                after = [u for u in us if u[0] >= span[1]]
                for cand in ([after[0][1]] if after else []), ([before[-1][0]] if before else []):
                    if cand and total() < budget:
                        new = [min(span[0], cand[0]), max(span[1], cand[0])]
                        if total() + (new[1] - new[0]) - (span[1] - span[0]) <= budget:
                            span[0], span[1] = new
                            grew = True
    blocks = [{"id": "E1", "source_id": "NVD description", "start": 0, "end": min(len(desc), max_description)}]
    lines = [EX_OPEN, head, "[E1] NVD description", f"(((\n{desc_shown}\n)))"]
    for s in order:
        merged: list[list[int]] = []
        for a, b in sorted(spans[s["id"]]):
            if merged and a <= merged[-1][1] + 1:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b])
        for a, b in merged:
            b = min(b, a + budget)
            eid = f"E{len(blocks) + 1}"
            blocks.append({"id": eid, "source_id": s["id"], "start": a, "end": b})
            lines.append(f"[{eid}] {s['url']}\n(((\n{s['text'][a:b].strip()}\n)))")
    lines.append(EX_CLOSE)
    return "\n".join(lines), blocks


def block_of(hit: Optional[dict], blocks: list[dict]) -> str:
    """The example passage ID whose text contains a located quote ('' if none does)."""
    if not hit:
        return ""
    for b in blocks:
        if b["source_id"] == hit["source"]["id"] and b["start"] <= hit["start"] and hit["end"] <= b["end"]:
            return b["id"]
    return ""


# --------------------------------------------------------------------------- quote fixes (reviewed by a human)
def load_fixes(path: str | Path) -> dict[tuple[str, str], dict]:
    p = Path(path)
    if not p.exists():
        return {}
    with p.open(newline="", encoding="utf-8") as f:
        return {(r["cve"], r["dim"]): r for r in csv.DictReader(f)}


def save_fixes(rows: list[dict], path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIX_COLUMNS, quoting=csv.QUOTE_ALL)
        w.writeheader()
        w.writerows(rows)


def _approved(row: Optional[dict]) -> bool:
    return bool(row) and row.get("approved", "").strip().lower() in ("yes", "y", "true", "1", "approved")


# --------------------------------------------------------------------------- building
def build_example(ref: RefCVE, ev: Evidence, fixes: dict) -> tuple[dict, list[dict], list[dict]]:
    """(example, quote-fix rows for non-verbatim quotes, reason passages not in the Evidence)."""
    if ref.set != "tuning":
        raise FewshotError(f"{ref.cve} is not a tuning CVE; few-shot examples come only from the tuning set")
    if ev.cve != ref.cve or ev.rejected:
        raise FewshotError(f"{ref.cve}: evidence missing or rejected")
    ev_norm = _norm(quotable_text(ev))
    srcs = sources(ev)
    outputs, inputs, unknown_tags, fix_rows, reason_missing, stale = {}, {}, [], [], [], []
    for dim in DIMS:
        lab = ref.labels[dim]
        reason, fields, unknown = parse_reason(dim, lab.reason)
        unknown_tags += [f"{dim}: [{t}]" for t in unknown]
        status = quote_status(lab.quote, ev_norm)
        passages, proposal, basis = relied_on(lab.quote, reason, ev)
        shown, shown_basis = None, "omitted"
        prior = fixes.get((ref.cve, dim))
        if prior is not None and prior.get("old_cell", "") != lab.quote:
            stale.append({"cve": ref.cve, "dim": dim, "approved": prior.get("approved", ""),
                          "reviewed_old_cell": prior.get("old_cell", ""), "sheet_now": lab.quote})
            prior = None  # the sheet cell changed since it was reviewed: propose again
        if status == "verbatim" and not is_note(lab.quote):
            shown, shown_basis = lab.quote, "sheet quote, verbatim in the Evidence"
        elif _approved(prior):
            q = prior["proposed_quote"].strip()
            hit = locate(q, srcs) if q else None
            if not hit:
                shown_basis = "omitted: approved quote is not word for word in the Evidence"
            elif is_note(q):
                shown_basis = "omitted: approved quote cites an Exploit tag, a CPE string or a rater note"
            else:
                shown, shown_basis = q, "approved replacement from quote_fixes.csv"
                passages = passages + [hit]
        if not (status == "verbatim" and not is_note(lab.quote)):
            if prior is not None:  # a reviewed row is kept exactly as the reviewer left it
                fix_rows.append({k: prior.get(k, "") for k in FIX_COLUMNS})
            else:
                text = proposal["source"]["text"][proposal["start"]:proposal["end"]].strip() if proposal else ""
                fix_rows.append({"cve": ref.cve, "dim": dim, "old_cell": lab.quote, "proposed_quote": text,
                                 "source_url": proposal["source"]["url"] if proposal else "",
                                 "basis": basis or "no Evidence passage fits", "approved": ""})
        for piece in _pieces(reason):
            if _norm(piece) not in ev_norm:
                reason_missing.append({"cve": ref.cve, "dim": dim, "passage": piece})
        shown_hit = locate(shown, srcs) if shown else None
        if shown_hit:
            passages = [shown_hit] + passages  # the quoted passage is always part of the example input
        inputs[dim], blocks = example_input(ev, passages)
        pid = block_of(shown_hit, blocks)
        if shown and not pid:  # e.g. the quote sits beyond the cut of a long description
            shown, shown_basis = None, "omitted: the quoted passage does not fit in the shortened example input"
        outputs[dim] = {"letter": lab.decision, **({"passage_id": pid, "quote": shown} if shown else {}),
                        "reason": reason, **fields,
                        "sheet_quote": lab.quote, "sheet_quote_status": status, "quote_basis": shown_basis,
                        "sheet_label_status": lab.label_status}
    outputs["HL"]["root_unpatchable"] = bool(outputs["MS"].get("root_unpatchable"))  # HL reports it; MS consumes it
    example = {"cve": ref.cve, "snapshot_id": ev.snapshot_id, "evidence_sha256": ev.evidence_sha256,
               "inputs": inputs, "outputs": outputs, "unknown_tags": unknown_tags, "stale_fix_rows": stale}
    return example, fix_rows, reason_missing


def es_family(content_type: str) -> str:
    c = content_type.lower()
    for key, fam in (("kev", "kev"), ("released exploit", "3a-released-tool"), ("numbered", "3b-numbered-procedure"),
                     ("different product", "different-product"), ("reproducer", "6b-reproducer"),
                     ("partial replication", "partial-replication"), ("scanner", "scanner"), ("enumerat", "scanner"),
                     ("vendor statement", "vendor-statement"), ("descriptive", "descriptive-only"),
                     ("crash report", "crash-report"), ("unread", "source-unread"), ("cannot be read", "source-unread")):
        if key in c:
            return fam
    if "demonstration" in c:
        return "6a-demonstration" + ("-side-channel-or-fi" if re.search(r"side.channel|fault", c) else "")
    return "other"


def coverage_keys(dim: str, out: dict) -> set[str]:
    """What an example demonstrates: its level, tags and the rubric rules its reason names."""
    keys = {f"letter:{out['letter']}"}
    for k in ("depth_unknown", "source_unread", "w_vendor_asserted", "root_unpatchable", "new_device_fix", "as_unknown"):
        if out.get(k):
            keys.add(k)
    for k in ("ms_tag", "as_evidence"):
        if out.get(k) and out[k] != "none":
            keys.add(f"{k}:{out[k]}")
    if dim == "ES":
        keys.add("content:" + es_family(out.get("content_type", "")))
    else:
        keys |= {f"rule:{n}" for n in re.findall(rf"{dim} rule (\d)", out["reason"])}
        if re.search(r"key distinction|shallowest|fallback|swap test|new-device rule|coverage test", out["reason"], re.I):
            keys |= {"distinction:" + m.lower() for m in
                     re.findall(r"shallowest|fallback|swap test|new-device rule|coverage test|key distinction", out["reason"], re.I)}
    return keys


def ineligible(examples: list[dict], dim: str) -> dict[str, str]:
    """Examples that must not be shown for a dimension, with the reason.

    PAD: an Extended or Invasive example whose shortened input holds no passage that places the
    interface or states the physical action (no shown quote) would teach the model to infer depth,
    which check C9 forbids."""
    out = {}
    if dim == "PAD":
        for e in examples:
            o = e["outputs"]["PAD"]
            if o["letter"] in ("E", "S") and not o.get("passage_id"):
                out[e["cve"]] = f"PAD {o['letter']} with no location passage in its shortened input"
    return out


def core_list(examples: list[dict], dim: str, k_min: int = 6, k_max: int = 8,
              required: Optional[list[str]] = None) -> tuple[list[str], list[str]]:
    """The example list for one dimension: the required examples, then every level, then as many
    tags / rules as fit (greedy cover, ties broken by sheet order).
    Returns (CVE list in sheet order, keys left uncovered)."""
    banned = ineligible(examples, dim)
    for c in required or []:
        if c in banned:
            raise FewshotError(f"required {dim} example {c} is not eligible: {banned[c]}")
    keysets = {e["cve"]: coverage_keys(dim, e["outputs"][dim]) for e in examples if e["cve"] not in banned}
    order = [e["cve"] for e in examples if e["cve"] not in banned]
    weight = lambda k: 100 if k.startswith("letter:") else 1  # noqa: E731  levels always come first
    remaining = set().union(*keysets.values())
    chosen: list[str] = []
    for c in required or []:
        if c not in keysets:
            raise FewshotError(f"required {dim} example {c} is not a tuning CVE")
        chosen.append(c)
        remaining -= keysets[c]
    while remaining and len(chosen) < k_max:
        best = max((c for c in order if c not in chosen),
                   key=lambda c: (sum(weight(k) for k in keysets[c] & remaining), -order.index(c)))
        if not keysets[best] & remaining:
            break
        chosen.append(best)
        remaining -= keysets[best]
    while len(chosen) < k_min:  # pad with the least-represented level
        counts = {l: sum(1 for c in chosen if f"letter:{l}" in keysets[c]) for l in LETTERS[dim]}
        rest = [c for c in order if c not in chosen]
        if not rest:
            break
        chosen.append(min(rest, key=lambda c: (min(counts[l] for l in LETTERS[dim] if f"letter:{l}" in keysets[c]), order.index(c))))
    return sorted(chosen, key=order.index), sorted(remaining)


def _hash(doc: dict) -> str:
    body = {k: v for k, v in doc.items() if k != "sha256"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def build(tuning: list[RefCVE], evidence: dict[str, Evidence], rubric_version: str, rubric_sha256: str,
          sheet_sha256: str, fixes: Optional[dict] = None,
          required: Optional[dict[str, list[str]]] = None) -> tuple[dict, list[dict], list[dict]]:
    """(examples document, quote-fix rows, reason passages not in the Evidence)."""
    examples, fix_rows, reason_missing = [], [], []
    for c in tuning:
        ex, rows, miss = build_example(c, evidence[c.cve], fixes or {})
        examples.append(ex)
        fix_rows += rows
        reason_missing += miss
    order = [e["cve"] for e in examples]
    core = {d: core_list(examples, d, k_max=CORE_MAX[d], required=(required or {}).get(d)) for d in DIMS}
    doc = {
        "format_version": FORMAT_VERSION, "rubric_version": rubric_version, "rubric_sha256": rubric_sha256,
        "source_sheet_sha256": sheet_sha256, "snapshot_id": examples[0]["snapshot_id"] if examples else "",
        "note": "Generated by scripts/build_fewshot.py from the reference sheet. Do not edit by hand.",
        "lists": {"core": {d: core[d][0] for d in DIMS}, "all": {d: order for d in DIMS}},
        "core_required": {d: list((required or {}).get(d, [])) for d in DIMS},
        "core_ineligible": {d: ineligible(examples, d) for d in DIMS},
        "core_uncovered": {d: core[d][1] for d in DIMS},
        "coverage": {d: sorted(set().union(*(coverage_keys(d, e["outputs"][d]) for e in examples))) for d in DIMS},
        "examples": examples,
    }
    doc["sha256"] = _hash(doc)
    return doc, fix_rows, reason_missing


def save(doc: dict, path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")


def load(path: str | Path) -> dict:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if doc.get("sha256") != _hash(doc):
        raise FewshotError(f"{path}: hash mismatch; the file was edited by hand. Regenerate it with build_fewshot.py")
    return doc


OUTPUT_FIELDS = {
    "PAD": ("letter", "location_passage_id", "passage_id", "quote", "reason", "depth_unknown"),
    "ES": ("letter", "content_type", "passage_id", "quote", "reference", "rationale", "source_unread", "w_vendor_asserted"),
    "HL": ("letter", "passage_id", "quote", "reason", "root_unpatchable"),
    "AS": ("letter", "passage_id", "quote", "reason", "as_unknown", "as_evidence"),
    "MS": ("letter", "ms_tag", "passage_id", "quote", "reason", "new_device_fix", "deployed_fix_passage_id"),
}
_ES_PARTS = re.compile(r"^\s*ES:\s*([^|]*)\|(.*)\|([^|]*?)->\s*(Theoretical|Demonstrated|Weaponized|Active)\b(.*)$", re.S)
_LEADING_TAGS = re.compile(r"^(\s*\[[^\]]{1,60}\]\s*)+")


def scorer_view(dim: str, full: dict) -> dict:
    """An example output in the field layout the scorer itself returns.

    ES: the sheet's reason string is split into content_type / reference / rationale (code assembles the
    string again). MS: the "[MS tag: ...]" prefix is dropped, since ms_tag is its own field. PAD: for an
    Extended or Invasive example with a shown quote, location_passage_id is the quoted passage."""
    out = dict(full)
    if dim == "ES":
        m = _ES_PARTS.match(full["reason"])
        if m:
            out["reference"] = _WS.sub(" ", m.group(3)).strip()
            out["rationale"] = _WS.sub(" ", (m.group(2).strip() + " " + m.group(5).strip(" .") ).strip())
        else:
            out["reference"], out["rationale"] = "", full["reason"]
    if dim == "MS":
        out["reason"] = _LEADING_TAGS.sub("", full["reason"]).strip()
        out["deployed_fix_passage_id"] = ""
    if dim == "PAD":
        if full["letter"] == "T":
            out["location_passage_id"] = ""
        elif full.get("passage_id"):
            out["location_passage_id"] = full["passage_id"]
    return {k: out[k] for k in OUTPUT_FIELDS[dim] if k in out}


def select(doc: dict, dim: str, list_name: str = "core") -> list[dict]:
    """This dimension's examples from a stored list: [{cve, input, output}]. Each scorer gets only
    its own dimension's examples; `output` holds only fields a scorer returns (quote only if shown)."""
    if list_name not in doc["lists"]:
        raise FewshotError(f"unknown example list {list_name!r}; stored lists: {sorted(doc['lists'])}")
    by_cve = {e["cve"]: e for e in doc["examples"]}
    return [{"cve": c, "input": by_cve[c]["inputs"][dim], "output": scorer_view(dim, by_cve[c]["outputs"][dim])}
            for c in doc["lists"][list_name][dim]]


def validate_letters(doc: dict) -> None:
    for e in doc["examples"]:
        for d in DIMS:
            if e["outputs"][d]["letter"] not in LETTERS[d]:
                raise FewshotError(f"{e['cve']} {d}: invalid letter")
