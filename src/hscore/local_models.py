"""Local open-weight models behind an OpenAI-compatible server (vLLM or Ollama).

`probe()` asks the server what it is running: the model list, the server type and version, the
context window it will actually use, and the quantization. `required_context()` measures the
largest prompt the run will send. `fit_problems()` compares the two, so a run fails at startup
with a clear message instead of a server silently truncating a prompt.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from typing import Optional

import httpx

from .config import Config

CHARS_PER_TOKEN = 3.0  # conservative for English text and code with Llama / Qwen tokenizers (most give 3.5-4.2)
OLLAMA_DEFAULT_CTX = 4096


def _root(base_url: str) -> str:
    return re.sub(r"/v1/?$", "", base_url.rstrip("/"))


def probe(cfg: Config, model_key: str, client: Optional[httpx.Client] = None) -> dict:
    """What the server reports. Missing facts fall back to what config.yaml declares."""
    m = cfg.models[model_key]
    ep = cfg.endpoints[m.endpoint]
    base = os.environ.get(ep.base_url_env, "").strip()
    out = {"model": m.name, "endpoint": m.endpoint, "base_url": base, "server": m.server or "", "server_version": "",
           "listed": False, "models_listed": [], "context_length": m.context_length, "context_source": "config.yaml",
           "quantization": m.quantization or "", "gpu": m.gpu or "", "problems": []}
    if not base:
        out["problems"].append(f"{ep.base_url_env} is not set in .env")
        return out
    http = client or httpx.Client(timeout=20)
    root = _root(base)
    try:
        r = http.get(f"{base.rstrip('/')}/models")
        r.raise_for_status()
        data = r.json().get("data", [])
    except Exception as e:  # unreachable server
        out["problems"].append(f"cannot reach {base} ({type(e).__name__}: {str(e)[:120]}); is the server running?")
        return out
    out["models_listed"] = [d.get("id") for d in data]
    entry = next((d for d in data if d.get("id") == m.name), None)
    out["listed"] = entry is not None
    if not entry:
        out["problems"].append(f"model {m.name!r} is not served at {base}; the server lists {out['models_listed'][:5]}")
    # vLLM: /version and max_model_len on the model entry
    if entry and entry.get("max_model_len"):
        out.update(server=out["server"] or "vllm", context_length=int(entry["max_model_len"]),
                   context_source="server (max_model_len)")
    try:
        v = http.get(f"{root}/version")
        if v.status_code == 200 and "version" in v.json():
            out["server"] = out["server"] or "vllm"
            out["server_version"] = str(v.json()["version"])
    except Exception:
        pass
    # Ollama: /api/version and /api/show
    try:
        v = http.get(f"{root}/api/version")
        if v.status_code == 200 and "version" in v.json():
            out["server"], out["server_version"] = "ollama", str(v.json()["version"])
            s = http.post(f"{root}/api/show", json={"model": m.name})
            if s.status_code == 200:
                info = s.json()
                out["quantization"] = (info.get("details") or {}).get("quantization_level") or out["quantization"]
                native = next((v for k, v in (info.get("model_info") or {}).items() if k.endswith(".context_length")), None)
                params = info.get("parameters") or ""
                num_ctx = re.search(r"num_ctx\s+(\d+)", params)
                env_ctx = os.environ.get("OLLAMA_CONTEXT_LENGTH")
                if num_ctx:
                    out.update(context_length=int(num_ctx.group(1)), context_source="ollama model parameter num_ctx")
                elif m.context_length:
                    out["context_source"] = ("config.yaml (Ollama does not report the context it uses; make sure the "
                                             "server runs with OLLAMA_CONTEXT_LENGTH or a Modelfile num_ctx at least this big)")
                else:
                    out.update(context_length=int(env_ctx) if env_ctx else OLLAMA_DEFAULT_CTX,
                               context_source="ollama default" if not env_ctx else "OLLAMA_CONTEXT_LENGTH")
                out["native_context_length"] = native
    except Exception:
        pass
    if not out["gpu"]:
        out["gpu"] = local_gpu() or "unknown (set models.<key>.gpu in config.yaml)"
    if not out["context_length"]:
        out["problems"].append("context length unknown: set models.<key>.context_length in config.yaml")
    return out


def local_gpu() -> str:
    """The GPUs of this machine, if nvidia-smi is available (the server may run elsewhere)."""
    if not shutil.which("nvidia-smi"):
        return ""
    try:
        r = subprocess.run(["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader"],
                           capture_output=True, text=True, timeout=10)
        return "; ".join(line.strip() for line in r.stdout.splitlines() if line.strip()) if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def count_tokens(text: str, cfg: Config, model_key: str, info: dict, client: Optional[httpx.Client] = None) -> tuple[int, str]:
    """(tokens, method). vLLM's /tokenize when available, otherwise a conservative estimate."""
    if info.get("server") == "vllm" and info.get("base_url"):
        try:
            http = client or httpx.Client(timeout=60)
            r = http.post(f"{_root(info['base_url'])}/tokenize", json={"model": info["model"], "prompt": text})
            if r.status_code == 200 and "count" in r.json():
                return int(r.json()["count"]), "server tokenizer"
        except Exception:
            pass
    return int(len(text) / CHARS_PER_TOKEN) + 1, f"estimate ({CHARS_PER_TOKEN} characters per token)"


def required_context(prompts: list[tuple[str, str, list[dict]]], cfg: Config, model_key: str, info: dict,
                     client: Optional[httpx.Client] = None) -> dict:
    """The largest prompt (system + user text, plus chat-template overhead) plus max_tokens.
    `prompts` = [(agent, cve, plain chat messages)]."""
    sized = sorted(((sum(len(m["content"]) for m in msgs), agent, cve, msgs) for agent, cve, msgs in prompts), reverse=True)
    if not sized:
        return {"tokens": 0, "agent": "", "cve": "", "method": "", "needed": cfg.llm.max_tokens}
    _, agent, cve, msgs = sized[0]
    tokens, method = count_tokens("\n\n".join(m["content"] for m in msgs), cfg, model_key, info, client)
    tokens += 64  # chat template
    return {"tokens": tokens, "agent": agent, "cve": cve, "method": method, "needed": tokens + cfg.llm.max_tokens}


def fit_problems(info: dict, need: dict) -> list[str]:
    ctx = info.get("context_length")
    if not ctx:
        return ["context length unknown"]
    if need["needed"] > ctx:
        return [f"the largest prompt ({need['agent']} for {need['cve']}: ~{need['tokens']:,} tokens, {need['method']}) "
                f"plus max_tokens ({need['needed'] - need['tokens']:,}) needs {need['needed']:,} tokens, but the server's "
                f"context is {ctx:,} ({info.get('context_source')}). Start the server with a larger context "
                "(vLLM --max-model-len; Ollama OLLAMA_CONTEXT_LENGTH or num_ctx), or lower prompt.target_excerpt_chars "
                "and prompt.reader_excerpt_chars in config.yaml."]
    return []


def manifest_block(info: dict) -> dict:
    return {k: info.get(k) for k in ("model", "endpoint", "server", "server_version", "quantization", "gpu",
                                     "context_length", "context_source", "native_context_length")}


def save(info: dict, path) -> None:
    from pathlib import Path
    Path(path).write_text(json.dumps(info, indent=1), encoding="utf-8")
