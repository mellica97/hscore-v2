#!/usr/bin/env python
"""Corpus run (spec Phase 6), once per model in `runs`.

    python scripts/run_corpus.py --pilot 50 --seed 20261112     # pilot: 50 random non-reference CVEs
    python scripts/run_corpus.py                                 # every non-rejected corpus CVE
    python scripts/run_corpus.py --resume                        # continue an interrupted run

Each CVE's result is written as soon as it finishes: to <state-dir>/results/<model>/<cve>.json (with
history) and to output/<run_id>/results.jsonl. The run manifest (output/<run_id>/manifest.json)
records the model, the temperature actually used, the critic mode, the rubric, few-shot file,
snapshot, config hash, code commit, the sample and the timings.

A pilot uses its own state directory (state/pilot by default), so the full run starts clean.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import random
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hscore import fewshot, local_models, review, runmeta, snapshot  # noqa: E402
from hscore.config import ROOT, load_config  # noqa: E402
from hscore.cost import LIST_PRICES, summarise_calls  # noqa: E402
from hscore.leak_guard import LeakGuard  # noqa: E402
from hscore.export import write_xlsx  # noqa: E402
from hscore.llm import LLMClient, check_models, new_run_id  # noqa: E402
from hscore.reference_sheet import load_corpus, load_reference  # noqa: E402
from hscore.researcher import Researcher  # noqa: E402
from hscore.rubric import load_rubric  # noqa: E402
from hscore.runner import Context, score_cve  # noqa: E402
from hscore.schema import Record  # noqa: E402
from hscore.store import Store  # noqa: E402


def utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def git_commit() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    except OSError:
        return ""


def fmt_dur(s: float) -> str:
    h, rem = divmod(int(round(s)), 3600)
    m, sec = divmod(rem, 60)
    return f"{h} h {m:02d} min" if h else f"{m} min {sec:02d} s"


def pilot_report(cfg, key, records, evidence, calls_path, timing, n_target, manifest) -> str:
    n = len(records)
    model = cfg.models[key].name
    st = collections.Counter(r.status for r in records)
    pilot = manifest.get("sample") is not None
    out = [f"# {'Pilot' if pilot else 'Corpus'} run: {key} ({model}), {n} corpus CVEs", "",
           (f"- Sample: {n} CVEs drawn at random with seed {manifest['sample']['seed']} from the "
            f"{manifest['sample']['pool_size']} corpus CVEs that are neither reference CVEs nor rejected." if pilot else
            f"- All {n} corpus CVEs ({sum(r.is_reference_cve for r in records)} of them reference CVEs, flagged; their "
            f"reference labels are never copied into model output). Rejected by NVD: {', '.join(manifest['rejected']) or 'none'}."),
           f"- Critic mode: {manifest['critic_mode']}; temperature requested {manifest['temperature']['requested']}, "
           f"used: {manifest['temperature']['used']} ({manifest['temperature']['note'] or 'as requested'})",
           f"- Few-shot file {manifest['fewshot_sha256'][:16]}..., rubric {manifest['rubric_version']} "
           f"{manifest['rubric_sha256'][:16]}..., snapshot {manifest['snapshot_id']}", "",
           "## Status", "",
           f"ok: {st['ok']}, review: {st['review']}, failed: {st['failed']}, rejected: {st['rejected']}", ""]
    failed = [r for r in records if r.status == "failed"]
    out += ["### Failed", "", *([f"- {r.cve}: {r.failure}" for r in failed] or ["- none"]), ""]
    codes = collections.Counter(x.split(":", 1)[1] for r in records for x in r.review_reasons)
    by_dim = collections.Counter(x for r in records for x in r.review_reasons)
    out += ["### Review reasons", "",
            f"{sum(r.status == 'review' for r in records)} CVEs, {sum(len(r.review_reasons) for r in records)} rows: "
            + (", ".join(f"{k}: {v}" for k, v in codes.most_common()) or "none"), "",
            "| dimension:reason | rows |", "|---|---|"]
    out += [f"| {k} | {v} |" for k, v in sorted(by_dim.items())] or ["| (none) | |"]
    out += ["", "Detail (CVE: reasons; the finding or check behind each):", ""]
    for r in records:
        if r.status != "review":
            continue
        why = []
        for x in r.review_reasons:
            d, code = x.split(":", 1)
            if code == "invalid-label":
                why += [f"{d} {f['check']}: {f['message'][:120]}" for f in r.check_failures if f["dim"] == d] or [f"{d}: no letter"]
            elif code == "critic-finding":
                why += [f"{d} {f['pattern_id']} ({f['source']}): {f.get('current_letter')} -> {f.get('recommended_letter')}"
                        for f in r.critic_findings if f.get("dimension") == d and str(f.get("effect", "")).startswith("queued")]
            else:
                why.append(f"{d}: {code}")
        out.append(f"- {r.cve}: " + "; ".join(why))
    # evidence
    refs = [ref for c in records if c.cve in evidence for ref in evidence[c.cve].references]
    unread = collections.Counter(ref.page.unreadable_reason or "?" for ref in refs if not ref.page.readable)
    problems = collections.Counter(p for c in records if c.cve in evidence for p in evidence[c.cve].problems)
    origins = collections.Counter(ref.origin for ref in refs)
    out += ["", "## References", "",
            f"{len(refs)} references for {n} CVEs ({len(refs) / max(1, n):.1f} per CVE; by origin: "
            + ", ".join(f"{k} {v}" for k, v in origins.most_common()) + "). "
            f"Readable: {sum(r.page.readable for r in refs)} ({sum(r.page.via_archive for r in refs)} from the web archive). "
            f"Unreadable: {sum(unread.values())}.", "",
            "| unreadable reason | references |", "|---|---|"]
    out += [f"| {k} | {v} |" for k, v in unread.most_common()] or ["| (none) | |"]
    out += ["", "Evidence problems: " + (", ".join(f"{k}: {v} CVE(s)" for k, v in problems.items()) or "none")]
    cats = collections.Counter(row["category"] for r in records for row in r.reference_table)
    out += ["", "Reference reader categories: " + ", ".join(f"{k} {v}" for k, v in cats.most_common())]
    # calls and tokens
    s = summarise_calls(cfg, calls_path)
    t = s["total"]
    out += ["", "## Calls and tokens per CVE", "",
            f"Mean per CVE: {t['calls'] / n:.1f} calls, {t['input_tokens'] / n:,.0f} input tokens "
            f"({t['cached_input_tokens'] / n:,.0f} read from cache), {t['output_tokens'] / n:,.0f} output tokens.", "",
            "| Agent | calls | mean input | mean output |", "|---|---|---|---|"]
    for agent, a in sorted(s["per_agent"].items()):
        c = max(1, a["calls"])
        out.append(f"| {agent} | {a['calls']} | {a['input_tokens'] // c:,} | {a['output_tokens'] // c:,} |")
    per_cve_calls = sorted(v["calls"] for k, v in s["per_cve"].items() if k != "-")
    if per_cve_calls:
        out.append(f"\nCalls per CVE: min {per_cve_calls[0]}, median {per_cve_calls[len(per_cve_calls) // 2]}, "
                   f"max {per_cve_calls[-1]}.")
    # time and projection
    k = n_target / n
    research_s, score_s = timing["research_s"], timing["score_s"]
    price = LIST_PRICES.get(model, {"input": 0, "cached_input": 0, "output": 0})
    plain = t["input_tokens"] - t["cached_input_tokens"]
    cost = (plain * price["input"] + t["cached_input_tokens"] * price["cached_input"] + t["output_tokens"] * price["output"]) / 1e6
    cost_nocache = (t["input_tokens"] * price["input"] + t["output_tokens"] * price["output"]) / 1e6
    evidence_errors = manifest.get("evidence_errors") or {}
    out += ["", f"Evidence errors (scored as failed): {len(evidence_errors)}"
            + ("".join(f"\n- {c}: {e}" for c, e in sorted(evidence_errors.items())) if evidence_errors else "")]
    out += ["", "## Run time", "",
            f"- Evidence (Researcher, no model): {fmt_dur(research_s)} for {timing['research_cves']} CVEs "
            f"({research_s / max(1, timing['research_cves']):.1f} s per CVE, {timing['network_calls']} network calls)",
            f"- Scoring ({cfg.prompt.cve_workers} CVEs in parallel): {fmt_dur(score_s)} ({score_s / n:.1f} s per CVE, wall clock)",
            f"- Total: {fmt_dur(research_s + score_s)}", ""]
    if not pilot:
        out += ["## Tokens and cost", "",
                f"- Calls: {t['calls']:,}; input tokens {t['input_tokens']:,} (read from cache {t['cached_input_tokens']:,}); "
                f"output tokens {t['output_tokens']:,}",
                f"- Cost at public list prices (input ${price['input']}, cached ${price['cached_input']}, output "
                f"${price['output']} per million tokens): ${cost:,.2f}; mean per CVE ${cost / max(1, n):.4f}",
                f"- Cost at the prices in config.yaml: ${t['cost_usd']:,.2f}"]
        return "\n".join(out) + "\n"
    out += [f"## Projection for {n_target} CVEs (scaled linearly from this pilot)", "",
            f"- Time: evidence ~{fmt_dur(research_s / max(1, timing['research_cves']) * n_target)}, "
            f"scoring ~{fmt_dur(score_s * k)}, total ~{fmt_dur(research_s / max(1, timing['research_cves']) * n_target + score_s * k)}",
            f"- Calls: ~{int(t['calls'] * k):,}; input tokens ~{int(t['input_tokens'] * k):,} "
            f"(read from cache ~{int(t['cached_input_tokens'] * k):,}); output tokens ~{int(t['output_tokens'] * k):,}",
            f"- Cost at public list prices (input ${price['input']}, cached ${price['cached_input']}, output "
            f"${price['output']} per million tokens): ~${cost * k:,.2f} as measured; ~${cost_nocache * k:,.2f} if no "
            "input is read from the cache",
            f"- Cost at the prices in config.yaml: ${t['cost_usd'] * k:,.2f}"]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--models", nargs="*", help="model keys (default: runs in config.yaml)")
    ap.add_argument("--pilot", type=int, default=0, help="score only N CVEs drawn at random (no reference CVEs)")
    ap.add_argument("--seed", type=int, default=20261112)
    ap.add_argument("--state-dir", default=None, help="default: state/pilot for a pilot, state/ otherwise")
    ap.add_argument("--resume", action="store_true", help="skip CVEs already stored with the same rubric and examples")
    ap.add_argument("--evidence-only", action="store_true", help="build the evidence and stop (no model calls)")
    ap.add_argument("--progress-every", type=int, default=25, help="print a progress line every N CVEs")
    ap.add_argument("--offline", action="store_true",
                    help="use only the snapshot in cache/ (fail if any evidence is missing); default when it was imported")
    ap.add_argument("--online", action="store_true", help="fetch missing evidence even for an imported snapshot")
    ap.add_argument("--allow-different-inputs", action="store_true",
                    help="run even if the rubric, few-shot file or snapshot differs from config.yaml's pins")
    a = ap.parse_args(argv)

    cfg = load_config()
    sheet = cfg.path(cfg.inputs.reference_sheet)
    refs = load_reference(sheet, cfg.inputs.tuning_count, cfg.inputs.eval_count)
    ref_ids = {c.cve for c in refs}
    corpus = load_corpus(cfg.path(cfg.inputs.corpus), cfg.inputs.corpus_count, ref_ids)
    rubric = load_rubric(cfg.path(cfg.rubric.path), cfg.rubric.version)
    guard = LeakGuard.from_sources(sheet, rubric.text, cfg.inputs.tuning_count, cfg.inputs.eval_count)
    doc = fewshot.load(cfg.path("data/fewshot/examples_v2.json"))
    cache_dir = ROOT / "cache"
    offline = a.offline or (snapshot.is_imported(cache_dir, cfg.snapshot.pinned) and not a.online)
    res = Researcher(cfg, offline=offline)
    offline = res.offline  # a sealed snapshot (such as the pinned one) is always read as offline
    known_rejected = set((res.cache.read_json("rejected.json") or {}).get("rejected", []))

    def refuse(problems: list[str], what: str) -> None:
        if problems and not a.allow_different_inputs:
            print(f"refusing to start: {what}:\n  - " + "\n  - ".join(problems)
                  + "\nFix the inputs, or pass --allow-different-inputs to run anyway (recorded in the manifest).")
            raise SystemExit(2)
    snap_digest = snapshot.digest(cache_dir, cfg.snapshot.pinned) if offline else None
    input_issues = runmeta.input_problems(cfg, rubric, doc["sha256"], snap_digest, offline)
    refuse(input_issues, "the inputs differ from the ones pinned in config.yaml")

    if a.pilot:
        pool = [c for c in corpus if c not in ref_ids and c not in known_rejected]
        cves = sorted(random.Random(a.seed).sample(pool, a.pilot), key=corpus.index)
        sample = {"seed": a.seed, "n": a.pilot, "pool_size": len(pool), "excluded_reference": len(ref_ids),
                  "excluded_rejected": sorted(known_rejected), "cves": cves}
    else:
        cves, sample = list(corpus), None
    state_dir = Path(a.state_dir) if a.state_dir else (ROOT / "state" / "pilot" if a.pilot else ROOT / "state")
    store = Store(state_dir)
    overrides = review.load_overrides(state_dir / "overrides.jsonl")

    if offline:
        missing = snapshot.evidence_status(cache_dir, cfg.snapshot.pinned, cves)
        if missing:
            print(f"offline run: snapshot {cfg.snapshot.pinned} has no evidence for {len(missing)} CVE(s), e.g. {missing[:5]}. "
                  "Import the shared snapshot (scripts/import_snapshot.py) or run with --online.")
            raise SystemExit(2)

    # ---- evidence first (no model calls), timed
    t0, calls0 = time.monotonic(), res.network_calls
    evidence, evidence_errors = {}, {}
    for i, cve in enumerate(cves, 1):
        try:
            evidence[cve] = res.research(cve)
        except Exception as e:  # one CVE's evidence failing never stops the run; it is scored as failed
            evidence_errors[cve] = f"{type(e).__name__}: {str(e)[:200]}"
        if i % a.progress_every == 0 or i == len(cves):
            el = time.monotonic() - t0
            print(f"  [{utc()}] evidence {i}/{len(cves)} in {fmt_dur(el)}, ETA {fmt_dur(el / i * (len(cves) - i))}; "
                  f"errors {len(evidence_errors)}", flush=True)
    research = {"research_s": time.monotonic() - t0, "research_cves": len(cves), "network_calls": res.network_calls - calls0}
    rejected = sorted(c for c, ev in evidence.items() if ev.rejected)
    research["evidence_errors"] = len(evidence_errors)
    snap_digest = snapshot.digest(cache_dir, cfg.snapshot.pinned)
    if a.evidence_only:
        refs_all = [r for ev in evidence.values() for r in ev.references]
        print(f"evidence for {len(cves)} CVEs in {research['research_s']:.0f} s ({research['network_calls']} network calls); "
              f"{len(refs_all)} references, {sum(r.page.readable for r in refs_all)} readable "
              f"({sum(r.page.rendered for r in refs_all)} rendered, {sum(r.page.via_archive for r in refs_all)} archive)")
        return 0

    for key in a.models or cfg.runs:
        run_id = new_run_id(("pilot" if a.pilot else "corpus") + f"_{key}")
        run_dir = ROOT / "output" / run_id
        check_models(cfg, [key], run_dir)
        client = LLMClient(cfg, key, run_id, run_dir, guard)
        probe_info = None
        if cfg.models[key].endpoint == "local":  # what the server runs, and whether every prompt fits its context
            probe_info = local_models.probe(cfg, key)
            need = local_models.required_context(runmeta.largest_prompts(cfg, rubric, doc, evidence, guard),
                                                 cfg, key, probe_info)
            probe_info["largest_prompt"] = need
            local_models.save(probe_info, run_dir / "local_model.json")
            problems = probe_info["problems"] + local_models.fit_problems(probe_info, need)
            if problems:
                print(f"{key}: cannot run:\n  - " + "\n  - ".join(problems))
                raise SystemExit(2)
            client.context_limits[key] = probe_info["context_length"]
            print(f"  {key}: {probe_info['server']} {probe_info['server_version']}, context {probe_info['context_length']:,} "
                  f"({probe_info['context_source']}); largest prompt ~{need['tokens']:,} tokens ({need['agent']}, {need['method']})")
        ctx = Context(cfg, rubric, doc, run_id, overrides=overrides)
        manifest = {
            "run_id": run_id, "kind": "pilot" if a.pilot else "corpus", "started": utc(), "finished": None,
            "model_key": key, "model": cfg.models[key].name, "endpoint": cfg.models[key].endpoint,
            "temperature": {"requested": cfg.llm.temperature, "used": None, "note": ""},
            "critic_mode": cfg.critic.mode_for(key), "adopt_requires_confidence": cfg.critic.adopt_requires_confidence,
            "model_info": runmeta.model_block(cfg, key, probe_info),
            "rubric_version": rubric.version, "rubric_sha256": rubric.sha256, "fewshot_sha256": doc["sha256"],
            "snapshot_sha256": snap_digest, "offline": offline,
            "pinned_inputs": {"rubric_sha256": cfg.pinned_inputs.rubric_sha256, "fewshot_sha256": cfg.pinned_inputs.fewshot_sha256,
                              "snapshot_sha256": cfg.snapshot.sha256},
            "allowed_different_inputs": bool(a.allow_different_inputs and input_issues), "input_differences": input_issues,
            "fewshot_list": cfg.prompt.fewshot_list, "snapshot_id": res.snapshot_id,
            "snapshot_date": res.manifest()["snapshot_date"],
            "config_sha256": hashlib.sha256(cfg.path("config.yaml").read_bytes()).hexdigest(),
            "code_commit": git_commit(), "state_dir": str(state_dir), "sample": sample,
            "cves": len(cves), "rejected": rejected, "evidence_errors": evidence_errors, "timing": dict(research)}
        (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")

        lock = threading.Lock()
        out_path = run_dir / "results.jsonl"
        todo = [c for c in cves]
        if a.resume:
            def done(c):
                r = store.load(key, c)
                return r is not None and r.rubric_sha256 == rubric.sha256 and r.fewshot_sha256 == doc["sha256"] \
                    and r.status != "failed"
            todo = [c for c in cves if not done(c)]
            print(f"  resume: {len(cves) - len(todo)} already stored, {len(todo)} to score")

        progress = {"done": 0, "status": collections.Counter()}
        t1 = time.monotonic()

        def one(cve):
            if cve in evidence_errors:
                rec = Record(cve=cve, status="failed", run_id=run_id, model=key, failure=f"evidence: {evidence_errors[cve]}")
            else:
                try:
                    rec = score_cve(evidence[cve], client, ctx)
                except Exception as e:  # an unexpected error on one CVE is recorded, and the run goes on
                    rec = Record(cve=cve, status="failed", run_id=run_id, model=key,
                                 failure=f"scoring: {type(e).__name__}: {str(e)[:200]}")
            rec.is_reference_cve = cve in ref_ids
            store.save(rec, event=manifest["kind"])
            with lock:
                with out_path.open("a", encoding="utf-8") as f:
                    f.write(rec.model_dump_json() + "\n")
                progress["done"] += 1
                progress["status"][rec.status] += 1
                k = progress["done"]
                if k % a.progress_every == 0 or k == len(todo):
                    el = time.monotonic() - t1
                    with client._log_lock:  # the client appends calls.jsonl under this lock: read whole lines only
                        u = summarise_calls(cfg, run_dir / "calls.jsonl")["total"]
                    line = (f"[{utc()}] {key}: {k}/{len(todo)} scored in {fmt_dur(el)}, ETA {fmt_dur(el / k * (len(todo) - k))}; "
                            + ", ".join(f"{s} {n}" for s, n in sorted(progress["status"].items()))
                            + f"; tokens so far: input {u['input_tokens']:,} (cache read {u['cached_input_tokens']:,}, "
                              f"cache write {u['cache_write_tokens']:,}), output {u['output_tokens']:,}")
                    print("  " + line, flush=True)
                    with (run_dir / "progress.log").open("a", encoding="utf-8") as f:
                        f.write(line + "\n")
            return rec

        with ThreadPoolExecutor(max_workers=cfg.prompt.cve_workers) as pool:
            list(pool.map(one, todo))
        score_s = time.monotonic() - t1
        records = [store.load(key, c) or Record(cve=c, status="failed", failure="not stored") for c in cves]

        used = client.temperature_used()
        manifest["temperature"]["used"] = used
        if used == "default":
            manifest["temperature"]["note"] = (f"{cfg.models[key].name} rejects temperature {cfg.llm.temperature:g}; every "
                                               "call was sent without a temperature, so the model ran at its default")
        manifest["finished"] = utc()
        manifest["timing"].update(score_s=score_s, scored=len(todo))
        manifest["status_counts"] = dict(collections.Counter(r.status for r in records))
        (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
        write_xlsx(records, run_dir / "results.xlsx")
        n_target = cfg.inputs.corpus_count - len(known_rejected | set(rejected))
        text = pilot_report(cfg, key, records, evidence, run_dir / "calls.jsonl",
                            {**research, "score_s": score_s}, n_target, manifest)
        (run_dir / ("pilot_report.md" if a.pilot else "corpus_report.md")).write_text(text, encoding="utf-8")
        print(text)
        print(f"run directory: {run_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
