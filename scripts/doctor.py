#!/usr/bin/env python
"""Check that this machine can run H-SCORE, and print what to fix.

    python scripts/doctor.py                       # the models in `runs`
    python scripts/doctor.py --models qwen2.5-32b  # a local model
    python scripts/doctor.py --no-network          # skip the endpoint checks

Checks: Python version, packages (against requirements.txt), Playwright and Chromium, .env (names only;
values are never printed), .gitignore, the rubric and few-shot hashes against config.yaml, the evidence
snapshot (present, imported, digest), each model's endpoint and model list, and for local models the
context window against the largest prompt. Exit code 1 if anything needs fixing.
"""
from __future__ import annotations

import argparse
import importlib.metadata as md
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

ROOT = Path(__file__).resolve().parents[1]
RESULTS: list[tuple[str, str, str]] = []


def ok(what: str, detail: str = "") -> None:
    RESULTS.append(("OK", what, detail))


def fix(what: str, how: str) -> None:
    RESULTS.append(("FIX", what, how))


def note(what: str, detail: str) -> None:
    RESULTS.append(("NOTE", what, detail))


def check_python() -> None:
    want = (ROOT / ".python-version").read_text().strip() if (ROOT / ".python-version").exists() else "3.12"
    have = f"{sys.version_info.major}.{sys.version_info.minor}"
    if have == want.rsplit(".", want.count(".") - 1)[0] or have == want:
        ok("Python", sys.version.split()[0])
    else:
        fix("Python", f"this is Python {sys.version.split()[0]}; use Python {want} (see README: Quickstart)")


def check_packages() -> None:
    bad = []
    for line in (ROOT / "requirements.txt").read_text().splitlines():
        m = re.match(r"^([A-Za-z0-9_.\-]+)==([^\s;#]+)", line.strip())
        if not m:
            continue
        name, want = m.groups()
        try:
            have = md.version(name)
        except md.PackageNotFoundError:
            bad.append(f"{name} missing")
            continue
        if have != want:
            bad.append(f"{name} {have} (requirements.txt pins {want})")
    if bad:
        fix("packages", "; ".join(bad) + " -> pip install -r requirements-lock.txt")
    else:
        ok("packages", "all match requirements.txt")


def check_playwright() -> None:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        fix("Playwright", "pip install -r requirements-lock.txt")
        return
    try:
        with sync_playwright() as p:
            b = p.chromium.launch(headless=True)
            version = b.version
            b.close()
        ok("Playwright + Chromium", version)
    except Exception as e:
        fix("Playwright + Chromium", f"{type(e).__name__}: {str(e).splitlines()[0][:100]} -> python -m playwright install chromium")


def check_gitignore() -> None:
    gi = (ROOT / ".gitignore").read_text().splitlines() if (ROOT / ".gitignore").exists() else []
    need = [".env", "cache/", "state/", "output/", "exports/", "review/"]
    missing = [n for n in need if n not in gi]
    (fix(".gitignore", f"add {missing}") if missing else ok(".gitignore", "covers " + ", ".join(need)))


def check_env(cfg, keys) -> None:
    from dotenv import dotenv_values
    envf = ROOT / ".env"
    if not envf.exists():
        fix(".env", "cp .env.example .env and fill in the values you need")
        return
    vals = dotenv_values(envf)
    needed = set()
    for k in keys:
        ep = cfg.endpoints[cfg.models[k].endpoint]
        needed.add(ep.base_url_env)
        if ep.api_key_env:
            needed.add(ep.api_key_env)
    missing = sorted(n for n in needed if not (vals.get(n) or os.environ.get(n)))
    (fix(".env", f"set {missing}") if missing else ok(".env", "has " + ", ".join(sorted(needed)) + " (values not shown)"))


def check_inputs(cfg):
    from hscore import fewshot
    from hscore.rubric import load_rubric
    rubric = load_rubric(cfg.path(cfg.rubric.path), cfg.rubric.version)
    doc = fewshot.load(cfg.path("data/fewshot/examples_v2.json"))
    for name, have, pin in (("rubric", rubric.sha256, cfg.pinned_inputs.rubric_sha256),
                            ("few-shot file", doc["sha256"], cfg.pinned_inputs.fewshot_sha256)):
        if not pin:
            note(f"{name} hash", f"{have[:16]}... (not pinned in config.yaml; scripts/pin_inputs.py)")
        elif pin == have:
            ok(f"{name} hash", f"{have[:16]}... matches config.yaml")
        else:
            fix(f"{name} hash", f"{have[:16]}... differs from config.yaml ({pin[:16]}...): pull the shared repo again, "
                "do not edit data/")
    return rubric, doc


def check_snapshot(cfg):
    from hscore import snapshot
    from hscore.reference_sheet import load_corpus, load_reference
    cache = ROOT / "cache"
    sid = cfg.snapshot.pinned
    if not (cache / "snapshots" / sid).is_dir():
        fix("snapshot", f"cache/snapshots/{sid} not found -> python scripts/import_snapshot.py snapshot_{sid}.tar.gz")
        return None
    dg = snapshot.digest(cache, sid)
    imported = snapshot.is_imported(cache, sid)
    if cfg.snapshot.sha256 and dg != cfg.snapshot.sha256:
        fix("snapshot digest", f"{dg[:16]}... differs from config.yaml ({cfg.snapshot.sha256[:16]}...): re-import the shared archive")
    elif cfg.snapshot.sha256:
        ok("snapshot digest", f"{sid} {dg[:16]}... matches config.yaml")
    else:
        note("snapshot digest", f"{sid} {dg[:16]}... (config.yaml pins none yet; offline runs need it)")
    refs = load_reference(cfg.path(cfg.inputs.reference_sheet), cfg.inputs.tuning_count, cfg.inputs.eval_count)
    corpus = load_corpus(cfg.path(cfg.inputs.corpus), cfg.inputs.corpus_count, {c.cve for c in refs})
    missing = snapshot.evidence_status(cache, sid, corpus)
    have = len(corpus) - len(missing)
    if imported and missing:
        fix("snapshot evidence", f"imported, but {len(missing)} corpus CVEs have no evidence (e.g. {missing[:3]})")
    elif imported:
        ok("snapshot evidence", f"imported; all {len(corpus)} corpus CVEs have evidence; runs are offline by default")
    else:
        note("snapshot evidence", f"built locally (not imported): {have} of {len(corpus)} corpus CVEs have evidence")
    return sid


def check_models(cfg, keys, rubric, doc, network: bool) -> None:
    from hscore import local_models, runmeta
    from hscore.leak_guard import LeakGuard
    from hscore.researcher import Researcher
    if not network:
        note("endpoints", "skipped (--no-network)")
        return
    for k in keys:
        m = cfg.models[k]
        if m.endpoint == "local":
            info = local_models.probe(cfg, k)
            if info["problems"]:
                for p in info["problems"]:
                    fix(f"{k} endpoint", p)
                continue
            ok(f"{k} endpoint", f"{info['server']} {info['server_version']} serves {m.name}; context "
               f"{info['context_length']:,} ({info['context_source']}); quantization {info['quantization'] or '?'}; "
               f"GPU {info['gpu']}")
            res = Researcher(cfg, offline=True)
            evid = {}
            for p in sorted((ROOT / "cache" / "snapshots" / cfg.snapshot.pinned / "evidence").glob("CVE-*.json")):
                e = res.load_evidence(p.stem)
                if e is not None:
                    evid[p.stem] = e
            if not evid:
                note(f"{k} context", "no evidence yet to measure the largest prompt")
                continue
            guard = LeakGuard.from_sources(cfg.path(cfg.inputs.reference_sheet), rubric.text,
                                           cfg.inputs.tuning_count, cfg.inputs.eval_count)
            need = local_models.required_context(runmeta.largest_prompts(cfg, rubric, doc, evid, guard), cfg, k, info)
            probs = local_models.fit_problems(info, need)
            (fix(f"{k} context", probs[0]) if probs else
             ok(f"{k} context", f"largest prompt ~{need['tokens']:,} tokens ({need['agent']}, {need['method']}) + "
                f"max_tokens fits {info['context_length']:,}"))
        else:
            try:
                import openai
                ep = cfg.endpoints[m.endpoint]
                client = openai.OpenAI(api_key=os.environ.get(ep.api_key_env or "", ""), max_retries=0, timeout=30,
                                       base_url=os.environ.get(ep.base_url_env, ""))
                ids = {x.id for x in client.models.list()}
                (ok(f"{k} endpoint", f"{m.endpoint} lists {m.name}") if m.name in ids else
                 fix(f"{k} endpoint", f"{m.endpoint} does not list {m.name}"))
            except Exception as e:
                fix(f"{k} endpoint", f"{type(e).__name__}: {str(e)[:120]} (check {cfg.endpoints[m.endpoint].base_url_env} "
                    f"and {cfg.endpoints[m.endpoint].api_key_env} in .env)")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--models", nargs="*")
    ap.add_argument("--no-network", action="store_true")
    a = ap.parse_args(argv)
    check_python()
    check_packages()
    check_playwright()
    check_gitignore()
    try:
        from hscore.config import load_config
        cfg = load_config()
    except Exception as e:
        fix("config.yaml", str(e)[:200])
        return report()
    keys = a.models or cfg.runs
    unknown = [k for k in keys if k not in cfg.models]
    if unknown:
        fix("models", f"not in config.yaml: {unknown}")
        return report()
    check_env(cfg, keys)
    rubric, doc = check_inputs(cfg)
    check_snapshot(cfg)
    check_models(cfg, keys, rubric, doc, not a.no_network)
    return report()


def report() -> int:
    width = max(len(w) for _, w, _ in RESULTS)
    for status, what, detail in RESULTS:
        print(f"{status:<5} {what:<{width}}  {detail}")
    n = sum(1 for s, _, _ in RESULTS if s == "FIX")
    print(f"\n{'nothing to fix' if not n else f'{n} thing(s) to fix'}")
    return 1 if n else 0


if __name__ == "__main__":
    raise SystemExit(main())
