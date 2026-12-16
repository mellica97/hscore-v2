"""The LLM layer: one function for every agent.

    client.call(agent_name, messages, json_schema, cve=...) -> parsed JSON (dict)

- Every endpoint is OpenAI-compatible and is reached with the `openai` client.
- Temperature 0 and a fixed max-tokens. If a model rejects a request parameter
  (e.g. accepts only its default temperature), the parameter is dropped, the
  request is re-sent, and the value actually used is recorded.
- The reply is validated with pydantic. One repair prompt naming the error is
  allowed; after that the item is failed. A call is never repeated to get a
  different answer.
- 429 / 5xx / connection errors are retried with exponential backoff, at most
  `max_tries` tries in total.
- The leak guard runs on every call before anything is sent.
- Every HTTP attempt is logged to output/<run_id>/calls.jsonl. Headers and keys
  are never logged, and all written text is scrubbed of secret values.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

import httpx
import openai
from pydantic import BaseModel, ValidationError

from .config import Config, ConfigError, scrub
from .leak_guard import LeakGuard


class LLMError(Exception):
    pass


class ItemFailed(LLMError):
    """The call produced no valid answer (HTTP failure after retries, or invalid JSON after one repair)."""


@dataclass
class CallMeta:
    model_key: str
    model: str
    temperature_used: Any = None  # 0 or "default"
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0
    cache_write_tokens: int = 0
    http_attempts: int = 0
    repaired: bool = False


@dataclass
class _ModelState:
    """What a model turned out to accept; learned from rejections, kept for the run."""
    drop_temperature: bool = False
    use_max_completion_tokens: bool = False
    drop_json_mode: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_run_id(label: str = "") -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}_{label}" if label else stamp


def _make_openai(cfg: Config, endpoint: str, http_client: Optional[httpx.Client] = None) -> tuple[openai.OpenAI, str]:
    ep = cfg.endpoints[endpoint]
    base_url = os.environ.get(ep.base_url_env, "").strip()
    if not base_url:
        raise ConfigError(f"endpoint {endpoint!r}: {ep.base_url_env} is not set in .env")
    key = os.environ.get(ep.api_key_env, "").strip() if ep.api_key_env else "not-needed"
    if ep.api_key_env and not key:
        raise ConfigError(f"endpoint {endpoint!r}: {ep.api_key_env} is not set in .env")
    client = openai.OpenAI(
        api_key=key, base_url=base_url, max_retries=0, timeout=cfg.llm.timeout_s, http_client=http_client
    )
    return client, base_url


def check_models(cfg: Config, model_keys: list[str], run_dir: str | Path,
                 http_client: Optional[httpx.Client] = None) -> dict:
    """GET /models on each endpoint in use, save the lists, and fail if a configured model is missing."""
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    out: dict[str, dict] = {}
    missing: list[str] = []
    for endpoint in sorted({cfg.models[k].endpoint for k in model_keys}):
        client, base_url = _make_openai(cfg, endpoint, http_client)
        ids = sorted(m.id for m in client.models.list())
        out[endpoint] = {"base_url": base_url, "models": ids}
        missing += [cfg.models[k].name for k in model_keys
                    if cfg.models[k].endpoint == endpoint and cfg.models[k].name not in ids]
    (run_dir / "available_models.json").write_text(scrub(json.dumps(out, indent=2)), encoding="utf-8")
    if missing:
        raise ConfigError(f"configured model(s) not offered by the endpoint: {sorted(set(missing))}")
    return out


def extract_json(text: str) -> Any:
    """Parse a JSON object from a reply, tolerating a code fence or surrounding prose."""
    t = (text or "").strip()
    m = re.search(r"```(?:json)?\s*(.*?)```", t, re.DOTALL)
    if m:
        t = m.group(1).strip()
    try:
        return json.loads(t)
    except json.JSONDecodeError:
        a, b = t.find("{"), t.rfind("}")
        if a == -1 or b <= a:
            raise
        return json.loads(t[a:b + 1])


class LLMClient:
    """Bound to one run and one model key: that model fills every agent role
    unless `agent_models` in config.yaml overrides a specific agent."""

    def __init__(self, cfg: Config, model_key: str, run_id: str, run_dir: str | Path, guard: LeakGuard,
                 *, http_client: Optional[httpx.Client] = None,
                 sleep: Callable[[float], None] = time.sleep):
        if model_key not in cfg.models:
            raise ConfigError(f"unknown model key {model_key!r}")
        if guard is None:
            raise ConfigError("a LeakGuard is required for every LLM client")
        self.cfg, self.model_key, self.run_id, self.guard = cfg, model_key, run_id, guard
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.calls_path = self.run_dir / "calls.jsonl"
        self._http_client, self._sleep = http_client, sleep
        self._clients: dict[str, openai.OpenAI] = {}
        self._states: dict[str, _ModelState] = {}
        self._log_lock = threading.Lock()
        self._sem = threading.BoundedSemaphore(cfg.llm.concurrency)
        self._rate_lock = threading.Lock()
        self._next_slot = 0.0
        self.context_limits: dict[str, int] = {}  # model key -> context tokens (local models), set by the run script
        self._warm_lock = threading.Lock()
        self._warm: dict[str, threading.Event] = {}  # fixed prefix -> set once its first call has finished

    # ---- plumbing -------------------------------------------------------
    def _model_for(self, agent_name: str) -> str:
        return self.cfg.agent_models.get(agent_name, self.model_key)

    def _client(self, endpoint: str) -> openai.OpenAI:
        if endpoint not in self._clients:
            self._clients[endpoint], _ = _make_openai(self.cfg, endpoint, self._http_client)
        return self._clients[endpoint]

    def _pace(self) -> None:
        interval = 60.0 / self.cfg.llm.requests_per_minute
        with self._rate_lock:
            now = time.monotonic()
            wait = max(0.0, self._next_slot - now)
            self._next_slot = max(now, self._next_slot) + interval
        if wait > 0:
            self._sleep(wait)

    def _log(self, entry: dict) -> None:
        line = scrub(json.dumps(entry, ensure_ascii=False, default=str))
        with self._log_lock:
            with self.calls_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")

    def temperature_used(self, model_key: Optional[str] = None) -> Any:
        st = self._states.get(model_key or self.model_key)
        return "default" if st and st.drop_temperature else self.cfg.llm.temperature

    # ---- one HTTP exchange (with parameter adaptation and backoff) -------
    def _params(self, st: _ModelState) -> dict:
        p: dict[str, Any] = {}
        if not st.drop_temperature:
            p["temperature"] = self.cfg.llm.temperature
        p["max_completion_tokens" if st.use_max_completion_tokens else "max_tokens"] = self.cfg.llm.max_tokens
        if self.cfg.llm.json_mode and not st.drop_json_mode:
            p["response_format"] = {"type": "json_object"}
        return p

    @staticmethod
    def _wire(m, messages: list[dict]) -> list[dict]:
        """Messages as sent. For models that need it, the fixed prefix (the system message: system text,
        rubric and few-shot examples) is marked so the gateway caches it. The text itself is unchanged."""
        if not m.cache_control or not messages or messages[0].get("role") != "system":
            return messages
        first = {"role": "system", "content": [{"type": "text", "text": messages[0]["content"],
                                                "cache_control": {"type": "ephemeral"}}]}
        return [first, *messages[1:]]

    @staticmethod
    def _adapt(st: _ModelState, message: str, sent: dict) -> bool:
        """A 400 that names a parameter THIS request sent: drop/replace it and re-send.

        Decided from the request's own parameters, not from the shared state: when several
        requests are in flight, the first rejection has already updated the state by the time
        the others are rejected, and they must be re-sent too."""
        msg = message.lower()
        with st.lock:
            if "temperature" in msg and "temperature" in sent:
                st.drop_temperature = True
                return True
            if "max_tokens" in msg and "max_tokens" in sent:
                st.use_max_completion_tokens = True
                return True
            if ("response_format" in msg or "json_object" in msg or "json mode" in msg) and "response_format" in sent:
                st.drop_json_mode = True
                return True
        return False

    def _exchange(self, agent: str, model_key: str, messages: list[dict], cve: Optional[str],
                  kind: str, meta: CallMeta) -> tuple[str, dict]:
        m = self.cfg.models[model_key]
        st = self._states.setdefault(model_key, _ModelState())
        client = self._client(m.endpoint)
        prompt_hash = hashlib.sha256(json.dumps(messages, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        prefix_hash = hashlib.sha256((messages[0]["content"] if messages and messages[0]["role"] == "system"
                                      else "").encode()).hexdigest()
        # `messages` here are the plain chat messages the leak guard returned
        base = {"run_id": self.run_id, "cve": cve, "agent": agent, "kind": kind, "model_key": model_key,
                "model": m.name, "endpoint": m.endpoint, "prompt_sha256": prompt_hash, "prefix_sha256": prefix_hash}
        tries = 0
        while True:
            params = self._params(st)
            temp_used = params.get("temperature", "default")
            self._pace()
            t0 = time.monotonic()
            status: Optional[int] = None
            err = ""
            retryable = False
            adapted = False
            resp = None
            with self._sem:
                try:
                    resp = client.chat.completions.create(model=m.name, messages=self._wire(m, messages), **params)
                    status = 200
                except openai.APIStatusError as e:
                    status, err = e.status_code, str(e)
                    retryable = status == 429 or status >= 500
                    if status == 400:
                        adapted = self._adapt(st, err, params)
                except (openai.APIConnectionError, openai.APITimeoutError) as e:
                    err, retryable = f"{type(e).__name__}: {e}", True
            latency = round(time.monotonic() - t0, 3)
            meta.http_attempts += 1
            entry = {"time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **base,
                     "http_status": status, "latency_s": latency, "temperature_used": temp_used,
                     "max_tokens": self.cfg.llm.max_tokens, "input_tokens": 0, "output_tokens": 0}
            if resp is not None:
                usage = getattr(resp, "usage", None)
                entry["input_tokens"] = getattr(usage, "prompt_tokens", 0) or 0
                entry["output_tokens"] = getattr(usage, "completion_tokens", 0) or 0
                details = (usage.model_dump().get("prompt_tokens_details") or {}) if usage is not None else {}
                entry["cached_input_tokens"] = details.get("cached_tokens") or 0
                entry["cache_write_tokens"] = details.get("cache_write_tokens") or details.get("cache_creation_tokens") or 0
                entry["raw_response"] = resp.model_dump(mode="json")
                meta.input_tokens += entry["input_tokens"]
                meta.output_tokens += entry["output_tokens"]
                meta.cached_input_tokens += entry["cached_input_tokens"]
                meta.cache_write_tokens += entry["cache_write_tokens"]
                meta.temperature_used = temp_used
                content = (resp.choices[0].message.content if resp.choices else "") or ""
                return content, entry  # caller adds parse_status and writes the log line
            entry.update({"parse_status": "http_error", "error": err})
            if adapted:
                entry["parse_status"] = "parameter_rejected"
                self._log(entry)
                continue  # not an answer and not a backoff try: re-send without the rejected parameter
            self._log(entry)
            tries += 1
            if not retryable or tries >= self.cfg.llm.max_tries:
                raise ItemFailed(f"{agent}: HTTP failure after {tries} tr{'y' if tries == 1 else 'ies'}: {scrub(err)[:300]}")
            self._sleep(min(self.cfg.llm.backoff_base_s * 2 ** (tries - 1), 60.0) + random.uniform(0, 0.5))

    # ---- the one function every agent uses --------------------------------
    def call(self, agent_name: str, messages: list[dict], json_schema: type[BaseModel],
             *, cve: Optional[str] = None) -> dict:
        return self.call_with_meta(agent_name, messages, json_schema, cve=cve)[0]

    def call_with_meta(self, agent_name: str, messages: list[dict], json_schema: type[BaseModel],
                       *, cve: Optional[str] = None) -> tuple[dict, CallMeta]:
        model_key = self._model_for(agent_name)
        meta = CallMeta(model_key=model_key, model=self.cfg.models[model_key].name)
        try:
            msgs, leak_events = self.guard.process(messages, target_cve=cve)
        except Exception as e:
            self._log({"time": _now(), "run_id": self.run_id,
                       "cve": cve, "agent": agent_name, "kind": "initial", "model_key": model_key,
                       "model": meta.model, "endpoint": self.cfg.models[model_key].endpoint,
                       "http_status": None, "input_tokens": 0, "output_tokens": 0,
                       "parse_status": "leak_blocked", "error": str(e)})
            raise
        limit = self.context_limits.get(model_key)
        if limit:
            est = int(sum(len(m["content"]) for m in msgs) / 3.0) + 64 + self.cfg.llm.max_tokens
            if est > limit:
                raise ItemFailed(f"{agent_name}: prompt does not fit the model's context: ~{est:,} tokens with max_tokens, "
                                 f"context {limit:,}")
        if leak_events:  # maskings in few-shot inputs, and other eval IDs the target's evidence mentions
            with self._log_lock:
                with (self.run_dir / "leak_guard.jsonl").open("a", encoding="utf-8") as f:
                    for ev in leak_events:
                        f.write(scrub(json.dumps({"time": _now(), "run_id": self.run_id, "cve": cve,
                                                  "agent": agent_name, **ev}, ensure_ascii=False)) + "\n")

        # The first call that uses a given fixed prefix (system text + rubric + examples) is sent alone, so
        # the gateway has the prefix in its cache before the calls that share it run in parallel.
        prefix = hashlib.sha256((msgs[0]["content"] if msgs and msgs[0]["role"] == "system" else "").encode()).hexdigest()
        with self._warm_lock:
            gate = self._warm.get((model_key, prefix))
            first = gate is None
            if first:
                gate = self._warm[(model_key, prefix)] = threading.Event()
        if not first:
            gate.wait(timeout=600)
        try:
            return self._answer(agent_name, model_key, msgs, json_schema, cve, meta)
        finally:
            if first:
                gate.set()

    def _answer(self, agent_name: str, model_key: str, msgs: list[dict], json_schema: type[BaseModel],
                cve: Optional[str], meta: CallMeta) -> tuple[dict, CallMeta]:
        error = ""
        for kind in ("initial", "repair"):
            content, entry = self._exchange(agent_name, model_key, msgs, cve, kind, meta)
            try:
                parsed = json_schema.model_validate(extract_json(content))
                entry["parse_status"] = "ok"
                self._log(entry)
                meta.repaired = kind == "repair"
                return parsed.model_dump(mode="json"), meta
            except json.JSONDecodeError as e:
                entry["parse_status"], error = "invalid_json", f"The reply was not valid JSON: {e}"
            except ValidationError as e:
                issues = "; ".join(f"{'.'.join(map(str, i['loc'])) or '(root)'}: {i['msg']}" for i in e.errors()[:8])
                entry["parse_status"], error = "schema_error", f"The JSON did not match the required schema: {issues}"
            entry["error"] = error
            self._log(entry)
            msgs = msgs + [
                {"role": "assistant", "content": content or "(empty reply)"},
                {"role": "user", "content": f"{error}\nReply again with only the corrected JSON object, "
                                            "with the same content otherwise."},
            ]
        raise ItemFailed(f"{agent_name}: invalid reply after one repair prompt: {error[:300]}")
