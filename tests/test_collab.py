"""Collaborator support: snapshot export/import, offline mode, pinned inputs, local models, merging,
packaging and the doctor command."""
import json
import subprocess
import sys
import tarfile
import zipfile

import httpx
import pytest

from hscore import local_models, runmeta, snapshot
from hscore.config import ROOT
from hscore.researcher import EvidenceMissing, OfflineError, Researcher
from hscore.schema import Record

sys.path.insert(0, str(ROOT / "scripts"))


def _fake_snapshot(cache):
    s = cache / "snapshots" / "S-x"
    (s / "evidence").mkdir(parents=True)
    (s / "pages").mkdir()
    (s / "manifest.json").write_text('{"snapshot_id": "S-x"}')
    blob = b"<html>advisory text</html>"
    import hashlib
    sha = hashlib.sha256(blob).hexdigest()
    (cache / "blobs" / sha[:2]).mkdir(parents=True)
    (cache / "blobs" / sha[:2] / sha).write_bytes(blob)
    (cache / "text" / sha[:2]).mkdir(parents=True)
    (cache / "text" / sha[:2] / f"{sha}.txt").write_text("advisory text")
    (s / "pages" / "p.json").write_text(json.dumps({"url": "https://a.example/x", "sha256": sha}))
    (s / "evidence" / "CVE-2099-0001.json").write_text('{"cve": "CVE-2099-0001"}')
    return s


def test_snapshot_export_import_roundtrip(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    _fake_snapshot(src)
    d = snapshot.digest(src, "S-x")
    man = snapshot.export(src, "S-x", tmp_path / "out" / "snap.tar.gz", {"rubric_sha256": "r"})
    assert man["digest"] == d and man["files"] == 5 and (tmp_path / "out" / "snap.tar.gz.sha256").exists()
    got = snapshot.import_archive(tmp_path / "out" / "snap.tar.gz", dst)
    assert got["digest"] == d and snapshot.digest(dst, "S-x") == d and snapshot.is_imported(dst, "S-x")
    assert snapshot.digest(dst, "S-x") == d  # the import marker is not part of the digest
    assert snapshot.evidence_status(dst, "S-x", ["CVE-2099-0001", "CVE-2099-0002"]) == ["CVE-2099-0002"]
    assert snapshot.import_archive(tmp_path / "out" / "snap.tar.gz", dst)["digest"] == d  # same snapshot again: fine


def test_snapshot_import_refuses_tampering(tmp_path):
    src = tmp_path / "src"
    _fake_snapshot(src)
    arc = tmp_path / "snap.tar.gz"
    snapshot.export(src, "S-x", arc)
    with pytest.raises(snapshot.SnapshotError, match="checksum mismatch"):
        snapshot.import_archive(arc, tmp_path / "d1", expected_sha256="0" * 64)
    bad = tmp_path / "bad.tar.gz"  # same manifest, one file changed, checksum recomputed by the tamperer
    with tarfile.open(arc) as t_in, tarfile.open(bad, "w:gz") as t_out:
        for m in t_in.getmembers():
            data = t_in.extractfile(m).read()
            if m.name.endswith("CVE-2099-0001.json"):
                data = b'{"cve": "CVE-2099-0001", "edited": true}'
                m.size = len(data)
            import io
            t_out.addfile(m, io.BytesIO(data))
    import hashlib
    with pytest.raises(snapshot.SnapshotError, match="differ from the archive manifest"):
        snapshot.import_archive(bad, tmp_path / "d2", expected_sha256=hashlib.sha256(bad.read_bytes()).hexdigest())
    other = tmp_path / "d3"
    _fake_snapshot(other)
    (other / "snapshots" / "S-x" / "evidence" / "CVE-2099-0009.json").write_text("{}")
    with pytest.raises(snapshot.SnapshotError, match="different snapshot"):
        snapshot.import_archive(arc, other)


def test_offline_researcher_never_fetches(cfg, tmp_path):
    res = Researcher(cfg, "S-off", cache_dir=tmp_path, offline=True, sleep=lambda s: None)
    with pytest.raises(EvidenceMissing):
        res.research("CVE-2099-0001")
    with pytest.raises(OfflineError):
        res._get("https://example.org/")
    from test_rules_runner import make_ev
    ev = make_ev()
    res.cache.write_json(ev.model_dump(mode="json"), "evidence", f"{ev.cve}.json")
    assert res.research(ev.cve) == ev  # returned as stored, never rebuilt


def test_input_pins(cfg, rubric):
    c = cfg.model_copy(deep=True)
    c.pinned_inputs.rubric_sha256, c.pinned_inputs.fewshot_sha256 = rubric.sha256, "f" * 64
    c.snapshot.sha256 = ""  # independent of the digest pinned in the real config.yaml
    assert runmeta.input_problems(c, rubric, "f" * 64, None, offline=False) == []
    assert "few-shot file sha256" in runmeta.input_problems(c, rubric, "e" * 64, None, offline=False)[0]
    assert "pins no snapshot digest" in runmeta.input_problems(c, rubric, "f" * 64, "d" * 64, offline=True)[0]
    c.snapshot.sha256 = "d" * 64
    assert runmeta.input_problems(c, rubric, "f" * 64, "d" * 64, offline=True) == []
    assert "digest is" in runmeta.input_problems(c, rubric, "f" * 64, "x" * 64, offline=True)[0]


def test_pinned_hashes_match_the_repository(cfg, rubric):
    from hscore import fewshot
    assert cfg.pinned_inputs.rubric_sha256 == rubric.sha256
    assert cfg.pinned_inputs.fewshot_sha256 == fewshot.load(cfg.path("data/fewshot/examples_v2.json"))["sha256"]


def test_pin_inputs_rewrites_only_the_value():
    from pin_inputs import set_value
    text = 'snapshot:\n  pinned: S1\n  sha256: ""   # keep this comment\n\npinned_inputs:\n  rubric_sha256: ""\n  fewshot_sha256: "aa"\n'
    t = set_value(text, "snapshot", "sha256", "bb")
    t = set_value(t, "pinned_inputs", "fewshot_sha256", "cc")
    assert 'sha256: "bb"   # keep this comment' in t and 'fewshot_sha256: "cc"' in t and 'rubric_sha256: ""' in t


# ---- local models ----------------------------------------------------------------------------------
def _server(kind, ctx=32768, listed="Qwen/Qwen2.5-32B-Instruct", num_ctx=None):
    def handler(req: httpx.Request):
        p = req.url.path
        if p == "/v1/models":
            entry = {"id": listed, "object": "model"}
            if kind == "vllm":
                entry["max_model_len"] = ctx
            return httpx.Response(200, json={"object": "list", "data": [entry]})
        if kind == "vllm" and p == "/version":
            return httpx.Response(200, json={"version": "0.8.5"})
        if kind == "vllm" and p == "/tokenize":
            return httpx.Response(200, json={"count": len(json.loads(req.content)["prompt"]) // 4})
        if kind == "ollama" and p == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0"})
        if kind == "ollama" and p == "/api/show":
            return httpx.Response(200, json={"details": {"quantization_level": "Q4_K_M"},
                                             "model_info": {"qwen2.context_length": 32768},
                                             "parameters": f"num_ctx {num_ctx}" if num_ctx else ""})
        return httpx.Response(404, json={})
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_probe_vllm(cfg, monkeypatch):
    monkeypatch.setenv("LOCAL_LLM_BASE_URL", "http://127.0.0.1:8000/v1")
    info = local_models.probe(cfg, "qwen2.5-32b", _server("vllm", ctx=32768))
    assert info["problems"] == [] and info["listed"] and info["server"] == "vllm" and info["server_version"] == "0.8.5"
    assert info["context_length"] == 32768 and info["context_source"] == "server (max_model_len)"
    block = runmeta.model_block(cfg, "qwen2.5-32b", info)
    assert {"model", "server", "server_version", "quantization", "gpu", "context_length"} <= set(block)
    assert block["model"] == "Qwen/Qwen2.5-32B-Instruct" and block["quantization"] == "bf16"


def test_probe_ollama_and_missing_model(cfg, monkeypatch):
    monkeypatch.setenv("LOCAL_LLM_BASE_URL", "http://127.0.0.1:11434/v1")
    info = local_models.probe(cfg, "qwen2.5-32b-ollama", _server("ollama", listed="qwen2.5:32b-instruct", num_ctx=8192))
    assert info["server"] == "ollama" and info["quantization"] == "Q4_K_M" and info["context_length"] == 8192
    assert info["context_source"].startswith("ollama model parameter")
    missing = local_models.probe(cfg, "qwen2.5-32b-ollama", _server("ollama", listed="llama3.3:70b"))
    assert any("is not served" in p for p in missing["problems"])
    monkeypatch.setenv("LOCAL_LLM_BASE_URL", "")
    assert "LOCAL_LLM_BASE_URL is not set" in local_models.probe(cfg, "qwen2.5-32b")["problems"][0]


def test_context_fit_check(cfg, rubric, guard, monkeypatch):
    from hscore import fewshot
    from test_rules_runner import make_ev
    doc = fewshot.load(cfg.path("data/fewshot/examples_v2.json"))
    prompts = runmeta.largest_prompts(cfg, rubric, doc, {"CVE-2099-0001": make_ev()}, guard)
    assert {a for a, _, _ in prompts} == {"pad_scorer", "es_scorer", "hl_scorer", "as_scorer", "ms_scorer",
                                          "reference_reader", "critic"}
    monkeypatch.setenv("LOCAL_LLM_BASE_URL", "http://127.0.0.1:8000/v1")
    small = local_models.probe(cfg, "qwen2.5-32b", _server("vllm", ctx=8192))
    need = local_models.required_context(prompts, cfg, "qwen2.5-32b", small, _server("vllm"))
    assert need["agent"] == "critic" and need["method"] == "server tokenizer"
    probs = local_models.fit_problems(small, need)
    assert probs and "--max-model-len" in probs[0] and "8,192" in probs[0]
    big = local_models.probe(cfg, "qwen2.5-32b", _server("vllm", ctx=131072))
    assert local_models.fit_problems(big, need) == []


def test_local_call_that_does_not_fit_fails_clearly(cfg, tmp_path, monkeypatch):
    from pydantic import BaseModel
    from hscore.leak_guard import LeakGuard
    from hscore.llm import ItemFailed, LLMClient
    monkeypatch.setenv("LOCAL_LLM_BASE_URL", "http://127.0.0.1:8000/v1")
    sent = []
    http = httpx.Client(transport=httpx.MockTransport(lambda r: sent.append(r) or httpx.Response(500)))
    client = LLMClient(cfg, "qwen2.5-32b", "r", tmp_path, LeakGuard(set()), http_client=http, sleep=lambda s: None)
    client.context_limits["qwen2.5-32b"] = 5000

    class Out(BaseModel):
        ok: bool
    with pytest.raises(ItemFailed, match="does not fit the model's context"):
        client.call("critic", [{"role": "system", "content": "x" * 20000}, {"role": "user", "content": "go"}], Out)
    assert sent == []  # nothing was sent, nothing was truncated


def test_local_models_cost_nothing_and_need_no_key(cfg):
    from hscore.cost import call_cost
    assert call_cost(cfg, "qwen2.5-32b", 10**6, 10**6) == 0.0
    assert cfg.endpoints["local"].api_key_env is None and cfg.llm.temperature == 0


# ---- merging and packaging ---------------------------------------------------------------------------
def _run(dirpath, key, letters, hashes, mode="advisory"):
    dirpath.mkdir(parents=True)
    (dirpath / "manifest.json").write_text(json.dumps({"run_id": dirpath.name, "model_key": key, "model": key,
                                                       "critic_mode": mode, "temperature": {"used": 0.0}, **hashes}))
    lines = []
    for cve, ls, h in letters:
        r = Record.model_validate({"cve": cve, "status": "ok", "model": key, "hscore": h,
                                   **{d: {"letter": l} for d, l in zip(("PAD", "ES", "HL", "AS", "MS"), ls)},
                                   "scorer_letters": dict(zip(("PAD", "ES", "HL", "AS", "MS"), ls))})
        lines.append(r.model_dump_json())
    (dirpath / "results.jsonl").write_text("\n".join(lines) + "\n")
    (dirpath / "calls.jsonl").write_text('{"raw_response": "secret-ish"}\n')
    return dirpath


def test_merge_runs(tmp_path):
    import merge_runs
    h = {"rubric_sha256": "r", "fewshot_sha256": "f", "snapshot_sha256": "s"}
    a = _run(tmp_path / "run_a", "gpt-luna", [("CVE-1", "TDFPU", 6.6), ("CVE-2", "EWHAM", 8.0), ("CVE-3", "TTVIF", 3.6)], h)
    b = _run(tmp_path / "run_b", "qwen2.5-32b", [("CVE-1", "TDFPU", 6.6), ("CVE-2", "TWHAM", 8.8), ("CVE-3", "TTFIF", 4.4)], h)
    assert merge_runs.main([str(a), str(b), "--out", str(tmp_path / "m")]) == 0
    rows = (tmp_path / "m" / "agreement.csv").read_text().splitlines()
    final = [r for r in rows if ",final," in r][0].split(",")
    hdr = rows[0].split(",")
    assert final[hdr.index("PAD_identical")] == "0.667" and final[hdr.index("ES_identical")] == "1.0"
    assert final[hdr.index("hscore_identical")] == "0.333"
    comp = (tmp_path / "m" / "comparison.csv").read_text()
    assert "gpt-luna:PAD" in comp and "qwen2.5-32b:H-SCORE" in comp
    c = _run(tmp_path / "run_c", "llama", [("CVE-1", "TDFPU", 6.6)], {**h, "snapshot_sha256": "other"})
    assert merge_runs.main([str(a), str(c), "--out", str(tmp_path / "m2")]) == 2  # different inputs: refused


def test_package_run_leaves_out_call_logs(tmp_path):
    import package_run
    d = _run(tmp_path / "run_a", "gpt-luna", [("CVE-1", "TDFPU", 6.6)], {"rubric_sha256": "r"})
    (d / "pilot_report.md").write_text("# report")
    (d / "leak_guard.jsonl").write_text("{}")
    out = tmp_path / "pkg.zip"
    assert package_run.main([str(d), "--out", str(out)]) == 0
    names = set(zipfile.ZipFile(out).namelist())
    assert names == {"run_a/manifest.json", "run_a/results.jsonl", "run_a/pilot_report.md"}


def test_doctor_runs_and_reports(tmp_path):
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "doctor.py"), "--no-network"], capture_output=True,
                       text=True, cwd=ROOT, timeout=300)
    out = r.stdout
    for item in ("Python", "packages", "Playwright", ".gitignore", ".env", "rubric hash", "few-shot file hash", "snapshot"):
        assert item in out, item
    assert "nothing to fix" in out or "thing(s) to fix" in out
