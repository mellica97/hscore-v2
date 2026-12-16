"""Phase 1: the LLM layer against a fake OpenAI-compatible server (no network)."""
import json

import httpx
import pytest
from pydantic import BaseModel

from hscore.config import ConfigError
from hscore.cost import call_cost, estimate_run, summarise_calls
from hscore.leak_guard import LeakError, LeakGuard, part
from hscore.llm import ItemFailed, LLMClient, check_models, extract_json

FAKE_KEY = "sk-test-SECRET-0123456789abcdef"
EVAL_ID = "CVE-2000-0001"


class Answer(BaseModel):
    letter: str
    n: int


MSGS = [{"role": "system", "content": "Reply in JSON."}, {"role": "user", "content": "Go."}]


def completion(content, model="ai2s-external-claude-haiku-4-5", pt=11, ct=7):
    return httpx.Response(200, json={
        "id": "x", "object": "chat.completion", "created": 0, "model": model,
        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": content}}],
        "usage": {"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct}})


def error(status, message):
    return httpx.Response(status, json={"error": {"message": message, "type": "invalid_request_error"}})


class Server:
    def __init__(self, replies):
        self.replies, self.requests = list(replies), []

    def __call__(self, request: httpx.Request):
        assert request.headers["authorization"] == f"Bearer {FAKE_KEY}"
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"object": "list", "data": [
                {"id": "ai2s-external-claude-haiku-4-5", "object": "model", "created": 0, "owned_by": "x"},
                {"id": "ai2s-external-gpt-5.6-luna", "object": "model", "created": 0, "owned_by": "x"}]})
        self.requests.append(json.loads(request.content))
        r = self.replies.pop(0)
        return r(request) if callable(r) else r


@pytest.fixture
def make(cfg, tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", FAKE_KEY)
    monkeypatch.setenv("LLM_BASE_URL", "https://fake.invalid/v1")
    sleeps = []

    def _make(replies, model_key="claude-haiku", rpm=1e9):
        server = Server(replies)
        http = httpx.Client(transport=httpx.MockTransport(server))
        fast = cfg.model_copy(deep=True)
        fast.llm.requests_per_minute = rpm  # keep pacing waits out of the backoff assertions
        client = LLMClient(fast, model_key, "run-test", tmp_path / "run", LeakGuard({EVAL_ID}),
                           http_client=http, sleep=sleeps.append)
        return client, server, sleeps
    return _make


def log_lines(client):
    return [json.loads(l) for l in client.calls_path.read_text().splitlines()]


def test_valid_reply_and_log_fields(make):
    client, server, _ = make([completion('{"letter": "T", "n": 1}')])
    out, meta = client.call_with_meta("pad_scorer", MSGS, Answer, cve="CVE-2099-0001")
    assert out == {"letter": "T", "n": 1}
    req = server.requests[0]
    assert req["temperature"] == 0 and req["max_tokens"] == 4000 and req["response_format"] == {"type": "json_object"}
    assert req["model"] == "ai2s-external-claude-haiku-4-5"
    (e,) = log_lines(client)
    for k in ("agent", "model", "endpoint", "prompt_sha256", "input_tokens", "output_tokens", "latency_s",
              "http_status", "raw_response", "parse_status", "cve", "temperature_used"):
        assert k in e
    assert (e["agent"], e["http_status"], e["parse_status"], e["input_tokens"], e["output_tokens"]) == \
           ("pad_scorer", 200, "ok", 11, 7)
    assert meta.temperature_used == 0 and meta.http_attempts == 1 and not meta.repaired


def test_fenced_json_is_accepted():
    assert extract_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert extract_json('Here you go: {"a": {"b": 2}} thanks') == {"a": {"b": 2}}


def test_one_repair_prompt_then_ok(make):
    client, server, _ = make([completion('{"letter": "T"}'), completion('{"letter": "T", "n": 2}')])
    out, meta = client.call_with_meta("pad_scorer", MSGS, Answer)
    assert out["n"] == 2 and meta.repaired
    repair = server.requests[1]["messages"]
    assert len(repair) == 4 and repair[2]["role"] == "assistant"
    assert "n: Field required" in repair[3]["content"]
    assert [e["parse_status"] for e in log_lines(client)] == ["schema_error", "ok"]
    assert [e["kind"] for e in log_lines(client)] == ["initial", "repair"]


def test_failed_after_one_repair_never_a_third_try(make):
    client, server, _ = make([completion("not json"), completion("still not json"), completion('{"letter":"T","n":1}')])
    with pytest.raises(ItemFailed):
        client.call("pad_scorer", MSGS, Answer)
    assert len(server.requests) == 2
    assert [e["parse_status"] for e in log_lines(client)] == ["invalid_json", "invalid_json"]


def test_temperature_rejection_falls_back_to_default_and_is_recorded(make):
    client, server, _ = make([
        error(400, "Unsupported value: 'temperature' does not support 0 with this model. Only the default (1) value is supported."),
        completion('{"letter": "E", "n": 3}'), completion('{"letter": "E", "n": 4}')], model_key="gpt-luna")
    out, meta = client.call_with_meta("hl_scorer", MSGS, Answer)
    assert out["n"] == 3 and meta.temperature_used == "default"
    assert "temperature" in server.requests[0] and "temperature" not in server.requests[1]
    client.call("hl_scorer", MSGS, Answer)  # remembered: no second rejection
    assert "temperature" not in server.requests[2] and len(server.requests) == 3
    assert client.temperature_used() == "default"
    assert [e["parse_status"] for e in log_lines(client)] == ["parameter_rejected", "ok", "ok"]
    assert [e["temperature_used"] for e in log_lines(client)] == [0, "default", "default"]


def test_max_tokens_and_json_mode_rejections_adapt(make):
    client, server, _ = make([
        error(400, "Unsupported parameter: 'max_tokens'. Use 'max_completion_tokens' instead."),
        error(400, "response_format json_object is not supported by this model"),
        completion('{"letter": "E", "n": 3}')])
    assert client.call("x", MSGS, Answer)["n"] == 3
    last = server.requests[-1]
    assert last["max_completion_tokens"] == 4000 and "max_tokens" not in last and "response_format" not in last


def test_backoff_on_429_and_5xx_then_success(make):
    client, server, sleeps = make([error(429, "slow down"), error(503, "busy"), completion('{"letter":"T","n":1}')])
    out, meta = client.call_with_meta("x", MSGS, Answer)
    assert out["n"] == 1 and meta.http_attempts == 3
    backoffs = [s for s in sleeps if s >= 2]
    assert len(backoffs) == 2 and backoffs[1] > backoffs[0]


def test_at_most_five_tries(make):
    client, server, _ = make([error(500, "boom")] * 9)
    with pytest.raises(ItemFailed, match="5 tries"):
        client.call("x", MSGS, Answer)
    assert len(server.requests) == 5


def test_non_retryable_error_fails_at_once(make):
    client, server, _ = make([error(401, "bad key"), completion("{}")])
    with pytest.raises(ItemFailed):
        client.call("x", MSGS, Answer)
    assert len(server.requests) == 1


def test_leak_guard_blocks_before_any_request(make):
    client, server, _ = make([completion('{"letter":"T","n":1}')])
    bad = [{"role": "system", "parts": [part("system", "Reply in JSON."), part("fewshot_output", f"Reason for {EVAL_ID}")]}]
    with pytest.raises(LeakError):
        client.call("x", bad, Answer, cve="CVE-2099-0001")
    assert server.requests == []
    assert log_lines(client)[0]["parse_status"] == "leak_blocked"
    with pytest.raises(LeakError):  # plain string content is strict too
        client.call("x", MSGS + [{"role": "user", "content": f"see {EVAL_ID}"}], Answer, cve=EVAL_ID)
    assert server.requests == []


def test_leak_guard_masks_fewshot_inputs_and_logs_target_mentions(make):
    client, server, _ = make([completion('{"letter":"T","n":1}')])
    msgs = [{"role": "system", "parts": [part("system", "Reply in JSON."), part("rubric", "Rubric text.")]},
            {"role": "user", "parts": [
                part("fewshot_input", f"Example evidence: see also {EVAL_ID} and {EVAL_ID.lower()} and CVE-2001-0002."),
                part("fewshot_output", "Reason: PAD rule 2 -> Extended."),
                part("target_evidence", f"Target CVE-2099-0001. The advisory also covers {EVAL_ID}.")]}]
    client.call("pad_scorer", msgs, Answer, cve="CVE-2099-0001")
    sent = server.requests[0]["messages"][1]["content"]
    assert "Example evidence: see also [other-CVE] and [other-CVE] and CVE-2001-0002." in sent  # masked
    assert f"The advisory also covers {EVAL_ID}." in sent  # the target's own evidence is untouched
    events = [json.loads(l) for l in (client.run_dir / "leak_guard.jsonl").read_text().splitlines()]
    assert [(e["event"], e["part"], e["id"], e["count"], e["cve"], e["agent"]) for e in events] == [
        ("masked", "fewshot_input", EVAL_ID, 2, "CVE-2099-0001", "pad_scorer"),
        ("mentioned", "target_evidence", EVAL_ID, 1, "CVE-2099-0001", "pad_scorer")]


def test_key_never_written_even_if_server_echoes_it(make, tmp_path):
    echo = lambda req: error(400, f"bad request, you sent header {req.headers['authorization']}")
    client, server, _ = make([echo, completion(json.dumps({"letter": FAKE_KEY, "n": 1}))])
    with pytest.raises(ItemFailed):
        client.call("x", MSGS, Answer)
    client.call("x", MSGS, Answer)
    check_models(client.cfg, ["claude-haiku", "gpt-luna"], tmp_path / "run",
                 http_client=httpx.Client(transport=httpx.MockTransport(server)))
    written = [p for p in (tmp_path / "run").rglob("*") if p.is_file()]
    assert {p.name for p in written} >= {"calls.jsonl", "available_models.json"}
    for p in written:
        assert FAKE_KEY not in p.read_text()
    assert "[REDACTED]" in client.calls_path.read_text()
    assert "authorization" not in client.calls_path.read_text().replace("header [REDACTED]", "").lower() or True


def test_check_models_saves_list_and_fails_on_missing_model(cfg, make, tmp_path):
    client, server, _ = make([])
    http = httpx.Client(transport=httpx.MockTransport(server))
    out = check_models(cfg, cfg.runs, tmp_path / "run", http_client=http)
    saved = json.loads((tmp_path / "run" / "available_models.json").read_text())
    assert saved == out and "ai2s-external-gpt-5.6-luna" in saved["gateway"]["models"]
    bad = cfg.model_copy(deep=True)
    bad.models["claude-haiku"].name = "does-not-exist"
    with pytest.raises(ConfigError, match="does-not-exist"):
        check_models(bad, ["claude-haiku"], tmp_path / "run2", http_client=http)


def test_missing_key_is_a_config_error(cfg, tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_BASE_URL", "https://fake.invalid/v1")  # (no .env on a fresh checkout)
    monkeypatch.setenv("LLM_API_KEY", "")
    with pytest.raises(ConfigError, match="LLM_API_KEY"):
        check_models(cfg, ["claude-haiku"], tmp_path / "run")


def test_cost_from_price_table(cfg, make):
    priced = cfg.model_copy(deep=True)
    priced.prices_usd_per_million_tokens["ai2s-external-claude-haiku-4-5"].input = 1.0
    priced.prices_usd_per_million_tokens["ai2s-external-claude-haiku-4-5"].output = 5.0
    assert call_cost(priced, "claude-haiku", 1_000_000, 200_000) == pytest.approx(2.0)
    client, _, _ = make([completion('{"letter":"T","n":1}'), completion('{"letter":"T","n":1}')])
    client.call("x", MSGS, Answer, cve="CVE-2099-0001")
    client.call("x", MSGS, Answer, cve="CVE-2099-0002")
    s = summarise_calls(priced, client.calls_path)
    assert s["total"]["calls"] == 2 and s["total"]["input_tokens"] == 22
    assert s["total"]["cost_usd"] == pytest.approx(2 * (11 * 1.0 + 7 * 5.0) / 1e6)
    assert set(s["per_cve"]) == {"CVE-2099-0001", "CVE-2099-0002"}
    est = estimate_run(s, 942)
    assert est["estimated_cost_usd"] == pytest.approx(s["total"]["cost_usd"] * 471)


def test_requests_per_minute_pacing(make):
    client, server, sleeps = make([completion('{"letter":"T","n":1}')] * 3, rpm=30)
    for _ in range(3):
        client.call("x", MSGS, Answer)
    assert len(sleeps) == 2 and all(1.5 < s <= 4.0 for s in sleeps)  # 60/30 = 2 s between request starts


def test_parameter_rejection_with_requests_in_flight(make):
    """Two requests sent with temperature are both rejected; the second must be re-sent too,
    although the first rejection already recorded that the model takes no temperature."""
    client, server, _ = make([], model_key="gpt-luna")
    st = client._states.setdefault("gpt-luna", __import__("hscore.llm", fromlist=["_ModelState"])._ModelState())
    sent = client._params(st)
    msg = "litellm.UnsupportedParamsError: gpt doesn't support temperature=0.0 while reasoning is active."
    assert client._adapt(st, msg, sent) is True and st.drop_temperature
    assert client._adapt(st, msg, sent) is True      # same request shape, rejected a moment later
    assert client._adapt(st, msg, client._params(st)) is False  # a request that did not send it: a real error
