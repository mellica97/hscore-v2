#!/usr/bin/env python
"""Tuning smoke test: the whole pipeline (Reference reader, scorers, critic, arbitrator, label
status, review queue) on the 21 tuning CVEs, once per model.

These are NOT results: the models see these CVEs as few-shot examples. The report shows the
match table against the sheet's letters, what the critic flagged, what was re-scored, what the
arbitrator changed, every C1-C10 failure, the review queue, real token counts with cache reads,
and a corpus cost estimate.

    python scripts/run_tuning.py                       # every model in `runs`
    python scripts/run_tuning.py --models claude-haiku --cves CVE-2022-28383

Records are also stored in state/tuning/results/<model>/ for the review queue.
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore import fewshot, review  # noqa: E402
from hscore.config import ROOT, load_config  # noqa: E402
from hscore.cost import summarise_calls  # noqa: E402
from hscore.leak_guard import LeakGuard  # noqa: E402
from hscore.llm import LLMClient, check_models, new_run_id  # noqa: E402
from hscore.reference_sheet import load_reference, tuning_set  # noqa: E402
from hscore.researcher import Researcher  # noqa: E402
from hscore.rubric import load_rubric  # noqa: E402
from hscore.runner import Context, score_cve  # noqa: E402
from hscore.schema import DIMS  # noqa: E402
from hscore.scorers import scorer_messages  # noqa: E402
from hscore.store import Store  # noqa: E402
from hscore.validation_hooks import load_flags  # noqa: E402

TUNING_STATE = ROOT / "state" / "tuning"
FLAGS = ROOT / "state" / "validation" / "reference_source_flags.csv"


def _redirected_to_index(ref) -> bool:
    """The page was redirected to a different, shorter path (an index or home page, not the document)."""
    a, b = urlparse(ref.url), urlparse(ref.page.final_url or ref.url)
    pa, pb = a.path.rstrip("/"), b.path.rstrip("/")
    return bool(pa) and pa != pb and len(pb) < len(pa) and not pb.endswith(pa.split("/")[-1])


def es_mismatch_cause(sheet_reason: str, sheet_letter: str, ev, rec) -> str:
    """Evidence gap (the page the sheet relies on is not in the Evidence) or model error (it is)."""
    if sheet_letter == "T":
        return "model error: the sheet scores Theoretical, so it relies on no page; the model scored higher"
    if "kev" in sheet_reason.lower()[:60]:
        return "model error: the sheet relies on the CISA KEV listing, which is a lookup in the Evidence"
    m = re.match(r"\s*ES:[^|]*\|(.*)\|([^|]*?)->", sheet_reason, re.S)
    named = (m.group(2) if m else sheet_reason).strip()
    domains = {d.lower().removeprefix("www.") for d in re.findall(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", named.lower())
               if not re.fullmatch(r"[\d.]+", d)}
    if "gist" in named.lower():
        domains.add("gist.github.com")
    rows = {row["id"]: row for row in rec.reference_table}
    if not domains:
        return f"undetermined by code: the sheet's reference field names no web page ({named[:80]!r})"
    refs = [r for r in ev.references if any(d in r.url.lower() for d in domains)]
    if not refs:
        return f"EVIDENCE GAP: the page the sheet relies on ({', '.join(sorted(domains))}) is not among the fetched references"
    readable = [r for r in refs if r.page.readable]
    if not readable:
        return f"EVIDENCE GAP: the page the sheet relies on ({', '.join(r.id for r in refs)}) is unreadable"
    redirected = [r for r in readable if _redirected_to_index(r) and not r.page.via_archive]
    if redirected and len(redirected) == len(readable):
        return ("EVIDENCE GAP: the page the sheet relies on redirects to an index page ("
                + "; ".join(f"{r.id} -> {r.page.final_url}" for r in redirected) + ")")
    srcs = fewshot.sources(ev)
    pieces = fewshot._pieces(sheet_reason)
    found = [x for x in pieces if fewshot.locate(x, srcs)]
    seen = "; ".join(f"{r.id} read as {rows.get(r.id, {}).get('category', '?')}"
                     + ("" if rows.get(r.id, {}).get("quote_verified") else " (reader quote not verified)") for r in readable)
    if pieces and not found:
        return (f"EVIDENCE GAP: the page is in the Evidence ({seen}) but the passage the sheet quotes is not in the "
                f"fetched text")
    return f"model error: the page the sheet relies on is in the Evidence ({seen})"


def first_pass_letter(rec, dim: str) -> str:
    """The letter after the scorers and the code rules, before the critic (stored on every record)."""
    if rec.scorer_letters.get(dim):
        return rec.scorer_letters[dim]
    for r in rec.rescored:
        if r.get("dimension") == dim and "letter_before" in r:
            return r["letter_before"]
    for a in rec.arbitration:
        if a["dimension"] == dim:
            return a["label_before"]
    for a in rec.rule_adjustments:
        if a.get("dim") == dim and a.get("rule") == "rule1":
            return a["old"]
    return getattr(rec, dim).letter


def call_stats(calls_path: Path) -> dict:
    rows = [json.loads(line) for line in calls_path.read_text().splitlines() if line.strip()] if calls_path.exists() else []
    per = collections.defaultdict(lambda: {"calls": 0, "input": 0, "cached": 0, "write": 0, "prefixes": set()})
    for r in rows:
        if r.get("http_status") != 200:
            continue
        a = per[r["agent"]]
        a["calls"] += 1
        a["input"] += r.get("input_tokens") or 0
        a["cached"] += r.get("cached_input_tokens") or 0
        a["write"] += r.get("cache_write_tokens") or 0
        if r.get("prefix_sha256"):
            a["prefixes"].add(r["prefix_sha256"])
    temps = collections.Counter(str(r.get("temperature_used")) for r in rows if r.get("http_status") == 200)
    statuses = collections.Counter(r.get("parse_status") for r in rows)
    return {"per_agent": per, "temperatures": temps, "parse": statuses, "rows": rows}


def report(cfg, model_key, records, tuning, calls_path, n_corpus, doc, evidence, rubric) -> str:
    by = {c.cve: c for c in tuning}
    ex = {e["cve"]: e for e in doc["examples"]}
    flags = load_flags(FLAGS)
    lst = cfg.prompt.fewshot_list
    pad_prompt = "\n".join(p["text"] for p in scorer_messages("PAD", rubric, doc, next(iter(evidence.values())),
                                                              list_name=lst)[0]["parts"])
    pad_list = doc["lists"][lst]["PAD"]
    out = [f"# Tuning smoke test: {model_key} ({cfg.models[model_key].name})", "",
           "Not results: the model has seen these CVEs as few-shot examples.", "",
           "## Checks before the run", "",
           f"- Rubric loaded: `{rubric.text.splitlines()[0].lstrip('# ').strip()}` (version {rubric.version}, frozen "
           f"{rubric.frozen_date}, sha256 {rubric.sha256[:16]}...)",
           "- PAD rule 4 in the PAD prompt: " + ("yes" if "4. Naming an interface or component is not a location." in pad_prompt else "NO"),
           f"- PAD example list ({len(pad_list)}): " + ", ".join(
               f"{c} ({ex[c]['outputs']['PAD']['letter']}{', depth-unknown' if ex[c]['outputs']['PAD']['depth_unknown'] else ''})"
               for c in pad_list),
           f"- One example file for every CVE: sha256 {doc['sha256'][:16]}...; list `{lst}`: "
           + ", ".join(f"{d} {len(doc['lists'][lst][d])}" for d in DIMS),
           f"- Critic mode: {cfg.critic.mode_for(model_key)}", ""]

    # ---- match table
    out += ["## Match table (final letter / sheet letter)", "",
            "| CVE | PAD | ES | HL | AS | MS | H-SCORE (model / sheet) | status | review reasons |",
            "|---|---|---|---|---|---|---|---|---|"]
    agree, first = collections.Counter(), collections.Counter()
    for r in records:
        cells = []
        for d in DIMS:
            m, s = getattr(r, d).letter or "-", by[r.cve].labels[d].decision
            agree[d] += m == s
            first[d] += first_pass_letter(r, d) == s
            cells.append(f"{m}/{s}" + ("" if m == s else " ✗"))
        out.append(f"| {r.cve} | " + " | ".join(cells) + f" | {r.hscore} / {by[r.cve].hscore} | {r.status} | "
                   f"{', '.join(r.review_reasons) or '-'} |")
    n = len(records)
    all5 = lambda f: sum(all(f(r, d) == by[r.cve].labels[d].decision for d in DIMS) for r in records)  # noqa: E731
    out += ["", "| Letters matching the sheet | PAD | ES | HL | AS | MS | all letters | all five |",
            "|---|---|---|---|---|---|---|---|",
            "| scorer-only (before the critic) | " + " | ".join(f"{first[d]}/{n}" for d in DIMS)
            + f" | {sum(first.values())}/{5 * n} | {all5(first_pass_letter)}/{n} |",
            "| final | " + " | ".join(f"{agree[d]}/{n}" for d in DIMS)
            + f" | {sum(agree.values())}/{5 * n} | {all5(lambda r, d: getattr(r, d).letter)}/{n} |",
            "| final minus scorer-only | " + " | ".join(f"{agree[d] - first[d]:+d}" for d in DIMS)
            + f" | {sum(agree.values()) - sum(first.values()):+d} | |", ""]
    moved = [(r.cve, d, r.scorer_letters.get(d, ''), getattr(r, d).letter, by[r.cve].labels[d].decision)
             for r in records for d in DIMS if r.scorer_letters.get(d) and r.scorer_letters[d] != getattr(r, d).letter]
    out += ["Letters the critic stage changed (scorer-only -> final; sheet):", "",
            *([f"- {c} {d}: {a} -> {b} (sheet {s}): " + ("better" if b == s else "worse" if a == s else "still wrong")
               for c, d, a, b, s in moved] or ["- none"]), ""]

    # ---- critic, re-scores, arbitrator, code
    crit = [(r.cve, f) for r in records for f in r.critic_findings if f.get("source") == "critic"]
    loc = [(r.cve, f) for r in records for f in r.critic_findings if f.get("source") == "code-location-terms"]
    kinds = collections.Counter((f["round"], f["pattern_id"], "valid" if f["valid"] else "discarded") for _, f in crit)
    out += ["## What the critic flagged", "",
            f"{len(crit)} finding(s) from the critic: "
            f"{sum(f['valid'] for _, f in crit)} valid ({sum(f['valid'] and f['disputes_label'] for _, f in crit)} "
            f"disputing a label), {sum(not f['valid'] for _, f in crit)} discarded by code. "
            f"Code added {sum(1 for r in records for f in r.critic_findings if f.get('source') == 'code')} finding(s) "
            "from failed checks.", "",
            "| Round | Pattern | valid | discarded |", "|---|---|---|---|"]
    for rnd, pid in sorted({(k[0], k[1]) for k in kinds}):
        out.append(f"| {rnd} | {pid} | {kinds[(rnd, pid, 'valid')]} | {kinds[(rnd, pid, 'discarded')]} |")
    out += ["", "Valid findings that dispute a label:", ""]
    out += [f"- {c} round {f['round']} {f['pattern_id']} {f['dimension']}: {f['current_letter']} -> recommends "
            f"{f['recommended_letter']} ({f['passage_id']}) | effect: {f.get('effect', 'none')} | "
            f"{' '.join((f.get('explanation') or '').split())[:200]}"
            for c, f in crit if f["valid"] and f["disputes_label"]] or ["- none"]
    out += ["", f"K2 findings added by code (PAD location quote has no location / action term): {len(loc)}", ""]
    out += [f"- {c} round {f['round']}: PAD {f['current_letter']}, location passage {f['passage_id'] or 'none'}, "
            f"quote \"{' '.join((f.get('quote') or '').split())[:160]}\" | effect: {f.get('effect', 'none')}"
            for c, f in loc] or ["- none"]
    disc = collections.Counter(re.sub(r"[:(].*", "", f["discard_reason"]).strip() for _, f in crit if not f["valid"])
    out += ["", "Why findings were discarded: " + (", ".join(f"{k} ({v})" for k, v in disc.most_common()) or "none"), ""]

    out += ["## Re-scored once after a finding", "", "| CVE | Dim | findings | before -> after | note |", "|---|---|---|---|---|"]
    resc = [(r.cve, x) for r in records for x in r.rescored if x.get("dimension") != "-"]
    out += [f"| {c} | {x['dimension']} | {', '.join(x['findings'])} | {x['letter_before']} -> {x['letter_after']} | {x.get('note') or ''} |"
            for c, x in resc] or ["| (none) | | | | |"]
    notes = [(r.cve, x["note"]) for r in records for x in r.rescored if x.get("dimension") == "-"]
    out += [f"- {c}: {nt}" for c, nt in notes]

    out += ["", "## What the arbitrator decided", "", "| CVE | Dim | pattern | label | critic recommends | decision | confident | result |",
            "|---|---|---|---|---|---|---|---|"]
    arb = [(r.cve, a) for r in records for a in r.arbitration]
    out += [f"| {c} | {a['dimension']} | {a['pattern_id']} | {a['label_before']} | {a['critic_recommended']} | "
            f"{a['decision'] or 'failed'} | {a['confident']} | {a['label_after']}{'' if a['resolved'] else ' (to review)'} |"
            for c, a in arb] or ["| (none) | | | | | | | |"]

    adj = [(r.cve, a) for r in records for a in r.rule_adjustments]
    out += ["", "## Changes made by code (PAD location rule, ES lookups, MS rule 1)", "",
            *([f"- {c}: {a['dim']} {a['rule']}: {a['old']} -> {a['new']} ({a['basis']})" for c, a in adj] or ["- none"])]

    # ---- PAD and ES mismatches
    out += ["", "## PAD mismatches: the model's reason", ""]
    pad_miss = [r for r in records if r.PAD.letter and r.PAD.letter != by[r.cve].labels["PAD"].decision]
    for r in pad_miss:
        out += [f"### {r.cve}: model {r.PAD.letter}, sheet {by[r.cve].labels['PAD'].decision}",
                f"- Model reason: {r.PAD.reason}",
                f"- Model quote ({r.PAD.passage_id or 'no passage'}; location passage: "
                f"{r.PAD.location_passage_id or 'none'}): \"{' '.join(r.PAD.quote.split())[:300]}\"",
                f"- Path scored: {r.PAD.path_scored}; depth_unknown: {r.PAD.depth_unknown}; confidence: {r.PAD.confidence}",
                f"- Sheet reason: {ex[r.cve]['outputs']['PAD']['reason']}", ""]
    out += ["(none)", ""] if not pad_miss else []
    out += ["## ES mismatches: evidence gap or model error", ""]
    es_miss = [r for r in records if r.ES.letter and r.ES.letter != by[r.cve].labels["ES"].decision]
    for r in es_miss:
        sheet = ex[r.cve]["outputs"]["ES"]
        flag = flags.get((r.cve, "ES"), {})
        out += [f"### {r.cve}: model {r.ES.letter}, sheet {sheet['letter']}",
                f"- Cause: {es_mismatch_cause(sheet['reason'], sheet['letter'], evidence[r.cve], r)}",
                f"- Reference-source flag on the sheet cell: {flag.get('flag', 'not computed')}"
                + (f" ({flag.get('note')})" if flag.get("note") else ""),
                f"- Model reason: {r.ES.reason}",
                f"- Sheet reason: {sheet['reason']}", ""]
    out += ["(none)", ""] if not es_miss else []

    # ---- checks, label status, review queue, failures
    fails = [(r.cve, f) for r in records for f in r.check_failures]
    fk = collections.Counter(f["check"] for _, f in fails)
    out += ["## C1-C10 failures (final labels)", "",
            f"{len(fails)} failure(s): " + (", ".join(f"{k}: {v}" for k, v in sorted(fk.items())) or "none"), ""]
    out += [f"- {c} {f['check']} {f['dim']}: {f['message']}" for c, f in fails]
    ls = collections.Counter((d, getattr(r, d).label_status) for r in records for d in DIMS)
    out += ["", "## Label status", "", "| | verified | unconfirmed | computed-default |", "|---|---|---|---|"]
    out += [f"| {d} | {ls[(d, 'verified')]} | {ls[(d, 'unconfirmed')]} | {ls[(d, 'computed-default')]} |" for d in DIMS]
    rq = collections.Counter(x.split(":", 1)[1] for r in records for x in r.review_reasons)
    out += ["", "## Review queue", "",
            f"{sum(r.status == 'review' for r in records)} of {n} CVEs go to review, {sum(len(r.review_reasons) for r in records)} "
            "row(s): " + (", ".join(f"{k}: {v}" for k, v in rq.most_common()) or "none")]
    failed = [r for r in records if r.status == "failed"]
    out += ["", "## Failed items", "", *([f"- {r.cve}: {r.failure}" for r in failed] or ["- none"])]

    # ---- reader
    rows = [row for r in records for row in r.reference_table]
    cats = collections.Counter(row["category"] for row in rows)
    readable = [row for row in rows if row["category"] != "source-unread" and not row.get("same_text_as")]
    out += ["", "## Reference reader", "", "Categories: " + ", ".join(f"{k}: {v}" for k, v in cats.most_common()),
            f"Quotes: {sum(row['quote_verified'] and not row.get('quote_repaired') for row in readable)} verified first time, "
            f"{sum(bool(row.get('quote_repaired')) for row in readable)} verified after the repair prompt, "
            f"{sum(not row['quote_verified'] for row in readable)} still not verified (cannot support a level)", "",
            "GitHub repositories (kept by the search / reader's category):"]
    for r in records:
        gh = [row for row in r.reference_table if row["origin"] == "github-search"]
        if gh:
            out.append(f"- {r.cve}: " + "; ".join(f"{row['url'].split('github.com/')[-1]} = {row['category']}" for row in gh))

    # ---- tokens and cache
    s = summarise_calls(cfg, calls_path)
    st = call_stats(calls_path)
    out += ["", "## Tokens per call and cache reads (real counts from the gateway)", "",
            "| Agent | calls | mean input | of which read from cache | share cached | mean output | distinct fixed prefixes |",
            "|---|---|---|---|---|---|---|"]
    for agent, a in sorted(s["per_agent"].items()):
        c = max(1, a["calls"])
        p = st["per_agent"].get(agent, {"prefixes": set()})
        share = a["cached_input_tokens"] / a["input_tokens"] if a["input_tokens"] else 0
        out.append(f"| {agent} | {a['calls']} | {a['input_tokens'] // c:,} | {a['cached_input_tokens'] // c:,} | "
                   f"{share:.0%} | {a['output_tokens'] // c:,} | {len(p['prefixes'])} |")
    t = s["total"]
    k = n_corpus / max(1, n)
    share = t["cached_input_tokens"] / t["input_tokens"] if t["input_tokens"] else 0
    out += ["", "The arbitrator has one fixed prefix per dimension; every other agent should show exactly one.",
            f"Temperature used per call: " + ", ".join(f"{v}: {c}" for v, c in st["temperatures"].items())
            + "; call outcomes: " + ", ".join(f"{v}: {c}" for v, c in st["parse"].items()), "",
            f"Per CVE (mean of {n}): {t['calls'] / n:.1f} calls, {t['input_tokens'] // n:,} input tokens "
            f"({t['cached_input_tokens'] // n:,} read from cache, {share:.0%}), {t['output_tokens'] // n:,} output tokens.", "",
            f"## Corpus estimate ({n_corpus} CVEs, scaled from this run, Phase 5 included)", "",
            f"- Calls: {int(t['calls'] * k):,}",
            f"- Input tokens: {int(t['input_tokens'] * k):,} (read from cache {int(t['cached_input_tokens'] * k):,})",
            f"- Output tokens: {int(t['output_tokens'] * k):,}",
            f"- Cost at the prices in config.yaml: ${t['cost_usd'] * k:,.2f}"]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--models", nargs="*")
    ap.add_argument("--cves", nargs="*")
    a = ap.parse_args(argv)
    cfg = load_config()
    sheet = cfg.path(cfg.inputs.reference_sheet)
    refs = load_reference(sheet, cfg.inputs.tuning_count, cfg.inputs.eval_count)
    tuning = [c for c in tuning_set(refs) if not a.cves or c.cve in a.cves]
    rubric = load_rubric(cfg.path(cfg.rubric.path), cfg.rubric.version)
    guard = LeakGuard.from_sources(sheet, rubric.text, cfg.inputs.tuning_count, cfg.inputs.eval_count)
    doc = fewshot.load(cfg.path("data/fewshot/examples_v2.json"))
    res = Researcher(cfg)
    evidence = {c.cve: res.research(c.cve) for c in tuning}
    store = Store(TUNING_STATE)
    overrides = review.load_overrides(TUNING_STATE / "overrides.jsonl")
    for key in a.models or cfg.runs:
        run_id = new_run_id(f"tuning_{key}")
        run_dir = ROOT / "output" / run_id
        check_models(cfg, [key], run_dir)
        client = LLMClient(cfg, key, run_id, run_dir, guard)
        ctx = Context(cfg, rubric, doc, run_id, overrides=overrides)

        def one(c):
            rec = score_cve(evidence[c.cve], client, ctx)
            rec.is_reference_cve = True
            store.save(rec, event="tuning-smoke-test")
            print(f"  {key} {c.cve}: {rec.vector or rec.status} status={rec.status} checks={len(rec.check_failures)}", flush=True)
            return rec
        with ThreadPoolExecutor(max_workers=cfg.prompt.cve_workers) as pool:
            records = list(pool.map(one, tuning))
        with (run_dir / "results.jsonl").open("w", encoding="utf-8") as f:
            for r in records:
                f.write(r.model_dump_json() + "\n")
        with (run_dir / "location_term_findings.jsonl").open("w", encoding="utf-8") as f:
            for r in records:  # one line per K2 finding that code added for a PAD location quote
                for x in r.critic_findings:
                    if x.get("source") == "code-location-terms":
                        f.write(json.dumps({"cve": r.cve, "model": r.model, **x}, ensure_ascii=False) + "\n")
        text = report(cfg, key, records, tuning, run_dir / "calls.jsonl", cfg.inputs.corpus_count - 1, doc, evidence, rubric)
        (run_dir / "tuning_report.md").write_text(text, encoding="utf-8")
        print(text)
        print(f"report: {run_dir / 'tuning_report.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
