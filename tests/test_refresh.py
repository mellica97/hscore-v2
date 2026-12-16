"""Phase 9: the dynamic refresh (spec section 9) against a fake web and a fake model (no network, no model calls)."""
import copy
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import httpx
import openpyxl
import pytest

from hscore import fewshot, refresh, review, snapshot
from hscore.config import ConfigError
from hscore.runner import Context, score_cve
from hscore.snapshot import SnapshotSealed
from hscore.store import Store
from test_rules_runner import ADV, GOOD, REPLIES, make_ev

A, B, C, D = "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0004"  # NVD change, KEV, GitHub, untouched
PARENT, MODEL = "S-parent", "gpt-luna"
NOW = datetime(2099, 6, 3, 12, 0, 0, tzinfo=timezone.utc)
TARGET = re.compile(r"<<<TARGET (P\d+)\n(.*?)\nTARGET \1>>>", re.S)
README_C = f"# {C} proof of concept\n\nRun exploit.py against the ACME X1000 to obtain a root shell.\n"
POC_QUOTE = "Run exploit.py against the ACME X1000 to obtain a root shell."
EDB_HEADER = ("id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,"
              "aliases,screenshot_url,application_url,source_url\n")


def nvd_record(cve, modified="2099-03-01T00:00:00.000", fixed=False):
    match = {"vulnerable": True, "criteria": "cpe:2.3:o:acme:x1000_firmware:*:*:*:*:*:*:*:*"}
    if fixed:
        match["versionEndExcluding"] = "2.0.1"  # a fixed version appears in the record
    return {"id": cve, "sourceIdentifier": "psirt@acme.example", "published": "2099-01-01T00:00:00.000",
            "lastModified": modified, "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "A physically proximate attacker can get a root shell on ACME X1000."}],
            "metrics": {}, "weaknesses": [], "configurations": [{"nodes": [{"cpeMatch": [match]}]}],
            "references": [{"url": u, "source": "psirt@acme.example", "tags": []}
                           for u in ("https://acme.example/adv", "https://mirror.example/adv", "https://gone.example/x")]}


class SmartFake:
    """Canned replies; the passage_id is set to the TARGET passage of the prompt that holds the quote."""
    model_key = MODEL

    def __init__(self, replies):
        self.replies, self.calls = copy.deepcopy(replies), []

    def temperature_used(self):
        return 0

    def call(self, agent, messages, schema, *, cve=None):
        self.calls.append((agent, cve))
        r = copy.deepcopy(self.replies[agent])
        r = r(cve) if callable(r) else r
        text = "\n".join(p["text"] for m in messages if m["role"] == "user" for p in m.get("parts", []))
        q = " ".join((r.get("quote") or "").split())
        hit = next((pid for pid, t in TARGET.findall(text) if q and q in " ".join(t.split())), None)
        if hit:
            r["passage_id"] = hit
            if "location_passage_id" in r:
                r["location_passage_id"] = hit
        return schema.model_validate(r).model_dump(mode="json")


def replies(reader_c="descriptive-analysis-only"):
    """During a refresh the reader sees C only for its new GitHub repository, and A for its re-fetched pages."""
    out = copy.deepcopy(REPLIES)
    base_reader = out["reference_reader"]
    out["reference_reader"] = lambda cve: (
        {**base_reader, "category": reader_c, "named_product_attacked": reader_c != "descriptive-analysis-only",
         "result_reported": False, "quote": POC_QUOTE} if cve == C else base_reader)
    out["ms_scorer"] = {**REPLIES["ms_scorer"], "letter": "P", "ms_tag": "partial-coverage",
                        "reason": "[MS tag: partial-coverage] MS rule -> Partial."}
    return out


class Web:
    def __init__(self):
        self.calls = []

    def __call__(self, req: httpx.Request):
        self.calls.append(str(req.url))
        host, path = req.url.host, req.url.path
        if host == "www.cisa.gov":
            return httpx.Response(200, json={"catalogVersion": "2099.06.01", "dateReleased": "2099-06-01T00:00:00Z", "count": 2,
                                             "vulnerabilities": [{"cveID": B, "dateAdded": "2099-05-01"},
                                                                 {"cveID": "CVE-2099-9999", "dateAdded": "2099-05-02"}]})
        if host == "services.nvd.nist.gov":
            assert "lastModStartDate" in req.url.params and "lastModEndDate" in req.url.params
            rec = nvd_record(A, modified="2099-06-02T00:00:00.000", fixed=True)
            return httpx.Response(200, json={"totalResults": 1, "resultsPerPage": 1, "startIndex": 0,
                                             "vulnerabilities": [{"cve": rec}]})
        if host == "cveawg.mitre.org":
            return httpx.Response(404, json={})
        if host == "api.github.com":
            if path == "/search/repositories":
                items = [{"full_name": "eve/x-poc", "html_url": "https://github.com/eve/x-poc", "description": "PoC",
                          "stargazers_count": 3, "fork": False, "created_at": "2099-05-01", "pushed_at": "2099-05-02",
                          "default_branch": "main"}] if C in req.url.params["q"] else []
                return httpx.Response(200, json={"total_count": len(items), "items": items})
            if path.endswith("/readme"):
                return httpx.Response(200, content=README_C.encode())
            if "/git/trees/" in path:
                return httpx.Response(200, json={"tree": [{"path": "exploit.py", "type": "blob", "size": 100}]})
            return httpx.Response(200, json={"full_name": "eve/x-poc", "description": "PoC", "default_branch": "main",
                                             "stargazers_count": 3, "created_at": "2099-05-01", "pushed_at": "2099-05-02"})
        if host in ("acme.example", "mirror.example"):  # the advisory again, now with more text around it
            more = "<p>Additional advisory details for the ACME X1000 product line are listed below.</p>" * 6
            return httpx.Response(200, content=f"<html><body><p>{ADV}</p>{more}</body></html>".encode(),
                                  headers={"content-type": "text/html"})
        return httpx.Response(404, content=b"<html><body>Not Found</body></html>", headers={"content-type": "text/html"})


def tree_hash(d: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(Path(d).rglob("*")):
        if p.is_file():
            h.update(f"{p.relative_to(d)}\0{hashlib.sha256(p.read_bytes()).hexdigest()}\n".encode())
    return h.hexdigest()


@pytest.fixture
def env(cfg, rubric, tmp_path, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "nvd-fake-key-0123456789")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_faketoken0123456789")
    c = cfg.model_copy(deep=True)
    c.researcher.use_web_archive, c.researcher.render_empty, c.researcher.per_host_delay_s = False, False, 0.0
    doc = fewshot.load(c.path("data/fewshot/examples_v2.json"))
    cache, state = tmp_path / "cache", tmp_path / "state"
    snap = cache / "snapshots" / PARENT
    for sub in ("nvd", "cverecord", "github_search", "evidence", "pages"):
        (snap / sub).mkdir(parents=True)
    (snap / "manifest.json").write_text(json.dumps({"snapshot_id": PARENT, "created": "2099-01-01T00:00:00Z",
                                                    "snapshot_date": "2099-01-01"}))  # no status: a finished snapshot
    (snap / "kev.json").write_text(json.dumps({"catalogVersion": "2099.01.01", "count": 0, "vulnerabilities": []}))
    (snap / "exploitdb.csv").write_text(EDB_HEADER)
    store = Store(state)
    for cve in (A, B, C, D):
        ev = make_ev(cve)
        ev.snapshot_id, ev.snapshot_date = PARENT, "2099-01-01"
        ev.evidence_sha256 = ev.compute_hash()
        (snap / "evidence" / f"{cve}.json").write_text(json.dumps(ev.model_dump(mode="json")))
        (snap / "nvd" / f"{cve}.json").write_text(json.dumps({"fetched": "2099-01-01T00:00:00Z", "data": nvd_record(cve)}))
        (snap / "cverecord" / f"{cve}.json").write_text(json.dumps({"fetched": "2099-01-01T00:00:00Z", "data": None}))
        (snap / "github_search" / f"{cve}.json").write_text(json.dumps({"fetched": "2099-01-01T00:00:00Z", "data": {
            "ok": True, "status": 200, "counts": {"found": 0}, "kept": [], "skipped": []}}))
        rec = score_cve(ev, SmartFake(REPLIES), Context(c, rubric, doc, "run-0"))
        assert rec.status == "ok" and rec.ES.letter == "D", rec.review_reasons
        store.save(rec, event="corpus")
    web = Web()
    fakes = {}

    def factory(model, run_id, run_dir):
        fakes[model] = SmartFake(env_replies[0])
        return fakes[model]

    env_replies = [replies()]

    def go(**kw):
        return refresh.run(c, state_dir=state, cache_root=cache, transport=httpx.MockTransport(web), sleep=lambda s: None,
                           now=NOW, client_factory=factory, out_root=tmp_path / "output", log=lambda s: None, **kw)
    return {"cfg": c, "cache": cache, "state": state, "store": store, "web": web, "go": go, "fakes": fakes,
            "replies": env_replies, "tmp": tmp_path, "doc": doc}


def log_rows(env):
    return [json.loads(x) for x in (env["state"] / refresh.LOG_FILE).read_text().splitlines()]


# ---- dry run ------------------------------------------------------------------
def test_dry_run_lists_every_trigger_and_writes_nothing(env):
    before = (tree_hash(env["cache"]), tree_hash(env["state"]))
    out = env["go"](dry_run=True, github="yes")
    assert (tree_hash(env["cache"]), tree_hash(env["state"])) == before and not (env["tmp"] / "output").exists()
    acts = {a["cve"]: a for a in out["actions"]}
    assert set(acts) == {A, B, C}  # D has no trigger
    assert acts[A]["rescore"] == ["ES", "MS"] and acts[A]["triggers"][0]["fields_changed"] == ["configurations"]
    assert acts[B]["kev_move"] == "2099-05-01" and acts[B]["rescore"] == []
    assert acts[C]["classify"] == ["eve/x-poc"] and acts[C]["rescore"] == []
    assert out["nvd"]["windows"] == 2  # 2099-01-01 .. 2099-06-03 is more than NVD's 120-day maximum
    assert all("PAD, HL, AS never re-scored" in refresh.describe(a) for a in out["actions"])
    assert "eve/x-poc" in refresh.format_plan(out) and not env["fakes"]  # no model client was even made


# ---- the real run -----------------------------------------------------------------
def test_refresh_rescores_only_es_and_ms_into_a_new_sealed_snapshot(env):
    store, cache = env["store"], env["cache"]
    old = {c: store.load(MODEL, c) for c in (A, B, C, D)}
    parent_digest = snapshot.digest(cache, PARENT)
    d_file = (env["state"] / "results" / MODEL / f"{D}.json").read_bytes()
    out = env["go"](github="yes")
    calls = env["fakes"][MODEL].calls
    new = {c: store.load(MODEL, c) for c in (A, B, C, D)}

    # (a) only ES and MS: PAD, HL and AS are exactly as before (letters, quotes, reasons); the scorers for them never ran
    assert {a for a, _ in calls} <= {"reference_reader", "es_scorer", "ms_scorer"}
    for c in (A, B, C):
        for d in ("PAD", "HL", "AS"):
            o, n = getattr(old[c], d).model_dump(), getattr(new[c], d).model_dump()
            assert {k: v for k, v in o.items() if not k.endswith("passage_id")} == \
                   {k: v for k, v in n.items() if not k.endswith("passage_id")}, (c, d)
    assert new[A].MS.letter == "P" and old[A].MS.letter == "F" and new[A].MS.source == "refresh"  # MS re-scored
    assert new[A].ES.letter == "D" and ("es_scorer", A) in calls and ("ms_scorer", A) in calls
    # passages were renumbered (the record now has CPE passages before the references), and still pass C8/C9
    assert old[A].PAD.passage_id != new[A].PAD.passage_id and new[A].PAD.location_passage_id == new[A].PAD.passage_id
    assert not [f for f in new[A].check_failures if f["dim"] in ("PAD", "HL", "AS")]

    # (b) the KEV-listed CVE moved to ES Active by the rule, with no model call for it
    assert new[B].ES.letter == "A" and "KEV listed 2099-05-01" in new[B].ES.reason and new[B].ES.source == "refresh"
    assert not [x for x in calls if x[1] == B]
    # (c) checks re-ran and the score was recomputed
    assert new[B].check_failures == [] and old[B].hscore == 4.0 and new[B].hscore == 5.2
    assert new[B].vector == "H-SCORE:5.2/PAD:E/ES:A/HL:F/AS:I/MS:F" and new[A].hscore != old[A].hscore
    # GitHub: the reader classified the new repository first; it is not exploit evidence, so ES was not re-scored
    assert ("reference_reader", C) in calls and ("es_scorer", C) not in calls and new[C].ES.letter == "D"
    assert new[C].reference_table[-1]["url"] == "https://github.com/eve/x-poc"

    # (d) the log: every change with time, CVE, model, dimension, old and new letter, reason and evidence hashes
    rows = log_rows(env)
    for r in rows:
        assert {"time", "cve", "model", "dimension", "old_letter", "new_letter", "reason", "evidence", "event"} <= set(r)
        assert {"snapshot_old", "snapshot_new", "evidence_sha256_old", "evidence_sha256_new"} <= set(r["evidence"])
    by = {(r["cve"], r["event"], r["dimension"]): r for r in rows}
    assert by[(B, "letter-changed", "ES")]["reason"] == "KEV listed 2099-05-01"
    assert (by[(B, "letter-changed", "ES")]["old_letter"], by[(B, "letter-changed", "ES")]["new_letter"]) == ("D", "A")
    assert by[(A, "letter-changed", "MS")]["new_letter"] == "P" and (A, "rescored-unchanged", "ES") in by
    assert (C, "classified", "ES") in by and "not exploit evidence" in by[(C, "classified", "ES")]["reason"]
    assert not [r for r in rows if r["dimension"] in ("PAD", "HL", "AS")]

    # (e) the untriggered CVE is untouched, byte for byte
    assert (env["state"] / "results" / MODEL / f"{D}.json").read_bytes() == d_file and not [r for r in rows if r["cve"] == D]

    # snapshots: the parent is unchanged and sealed; the new one is sealed and complete
    sid = out["snapshot"]["snapshot_id"]
    assert sid == "S20990603" and snapshot.digest(cache, PARENT) == parent_digest
    assert snapshot.seal_reason(cache, sid) == "it is sealed" and snapshot.digest(cache, sid) == out["snapshot"]["digest"]
    assert snapshot.evidence_status(cache, sid, [A, B, C, D]) == []
    assert {new[c].snapshot_id for c in (A, B, C)} == {sid} and new[D].snapshot_id == PARENT
    st = json.loads((env["state"] / refresh.STATE_FILE).read_text())
    assert st["snapshot"] == sid and st["nvd_checked_until"] == "2099-06-03T12:00:00Z" and st["pending"] == {}
    assert new[B].refresh_history[-1]["snapshot_old"] == PARENT and new[B].refresh_history[-1]["checks"] == "C1-C10"
    # nothing changed since: a second refresh finds no trigger and makes no snapshot
    again = env["go"](github="yes")
    assert again["actions"] == [] and again["snapshot"] is None


def test_github_hit_that_is_exploit_evidence_rescores_es(env):
    env["replies"][0] = replies(reader_c="released-exploit-code-or-tool")
    env["replies"][0]["es_scorer"] = {**REPLIES["es_scorer"], "letter": "W", "quote": POC_QUOTE,
                                      "content_type": "released exploit code", "reference": "R4", "rationale": "source 3a"}
    env["go"](github="yes", cves=[C])
    calls = env["fakes"][MODEL].calls
    rec = env["store"].load(MODEL, C)
    assert calls.index(("reference_reader", C)) < calls.index(("es_scorer", C))  # classified before ES could change
    assert rec.ES.letter == "W" and rec.MS.letter == "F" and ("ms_scorer", C) not in calls
    st = json.loads((env["state"] / refresh.STATE_FILE).read_text())
    assert st["nvd_checked_until"] is None and st["github_checked"] is None  # --cves never moves the check times on


# ---- overrides ------------------------------------------------------------------
def test_override_is_never_overwritten_and_is_requeued(env, rubric):
    store = env["store"]
    ov = {"cve": A, "model": MODEL, "dimension": "MS", "letter": "U", "tag": "declined", "reason": "vendor declined (test)",
          "reviewer": "tester", "date": "2099-05-30"}
    review.append_overrides([ov], env["state"] / "overrides.jsonl")
    store.save(review.finalize(store.load(MODEL, A), env["cfg"], [ov]), event="override")
    assert store.load(MODEL, A).MS.letter == "U"
    env["go"](github="no")
    rec, calls = store.load(MODEL, A), env["fakes"][MODEL].calls
    assert rec.MS.letter == "U" and rec.MS.source == "review" and ("ms_scorer", A) not in calls  # override kept, not re-scored
    assert ("es_scorer", A) in calls and "MS:evidence-changed" in rec.review_reasons and rec.status == "review"
    req = [r for r in log_rows(env) if r["event"] == "requeued"]
    assert [(r["cve"], r["dimension"], r["old_letter"], r["new_letter"]) for r in req] == [(A, "MS", "U", "U")]
    # the re-queued cell is in the review queue; a new decision answers it and clears the reason
    from review_queue import do_import
    queue = env["tmp"] / "queue.xlsx"
    review.export_queue([rec], {}, queue)
    wb = openpyxl.load_workbook(queue)
    ws = wb["Review queue"]
    head = [c.value for c in ws[1]]
    row = next(r for r in ws.iter_rows(min_row=2) if r[head.index("dimension")].value == "MS")
    assert "evidence-changed" in row[head.index("reason_code")].value
    for k, v in (("decision_letter", "M"), ("decision_tag", "vendor-mitigation"), ("decision_reason", "re-checked"),
                 ("reviewer", "tester")):
        row[head.index(k)].value = v
    wb.save(queue)
    do_import(env["cfg"], store, queue)
    after = store.load(MODEL, A)
    assert after.MS.letter == "M" and "MS:evidence-changed" not in after.review_reasons


# ---- limits and refusals ------------------------------------------------------------
def test_cost_limit_stops_before_any_model_call(env):
    before = tree_hash(env["state"] / "results")
    with pytest.raises(refresh.CostLimit, match="nothing was re-scored"):
        env["go"](github="no", max_cost_usd=0.0)
    assert tree_hash(env["state"] / "results") == before and not env["fakes"]


def test_only_configured_models_and_never_simulations_on_real_data(env, cfg):
    with pytest.raises(ConfigError, match="refresh.models"):
        env["go"](dry_run=True, models=["claude-haiku"])
    from hscore.config import ROOT
    with pytest.raises(refresh.RefreshError, match="simulated triggers are for tests only"):
        refresh.run(cfg, state_dir=ROOT / "state", simulate_kev=(A,), dry_run=True, log=lambda s: None)


def test_simulated_kev_listing_on_a_copy(env):
    env["go"](github="no", simulate_kev=(D + ":2099-06-01",))
    rec = env["store"].load(MODEL, D)
    assert rec.ES.letter == "A" and "KEV listed 2099-06-01" in rec.ES.reason
    row = next(r for r in log_rows(env) if r["cve"] == D and r["event"] == "letter-changed")
    assert row["simulated"] is True and row["triggers"] == ["kev (simulated)"]
    man = json.loads((env["cache"] / "snapshots" / "S20990603" / "manifest.json").read_text())
    assert D in man["simulated"] and man["kev"]["simulated_entries"] == [D]


def test_nvd_windows_respect_the_maximum_and_pages_are_followed(cfg, tmp_path, monkeypatch):
    seen = []

    def web(req):
        p = req.url.params
        seen.append((p["lastModStartDate"], p["lastModEndDate"], int(p["startIndex"])))
        start = int(p["startIndex"])
        vulns = [{"cve": {"id": f"CVE-2099-{start + i:04d}"}} for i in range(min(2, 3 - start))]
        return httpx.Response(200, json={"totalResults": 3, "resultsPerPage": 2, "vulnerabilities": vulns})
    from hscore.researcher import Researcher
    http = Researcher(cfg, "X", cache_dir=tmp_path, transport=httpx.MockTransport(web), sleep=lambda s: None)
    got, stats = refresh.nvd_modified(http, datetime(2099, 1, 1, tzinfo=timezone.utc), datetime(2099, 9, 1, tzinfo=timezone.utc),
                                      120, "k", log=lambda s: None)
    assert stats["windows"] == 3 and stats["pages"] == 6 and len(got) == 3
    assert [s[2] for s in seen] == [0, 2] * 3
    starts = [datetime.fromisoformat(s[0]) for s in seen[::2]]
    ends = [datetime.fromisoformat(s[1]) for s in seen[::2]]
    assert all((e - s).days <= 120 for s, e in zip(starts, ends)) and ends[-1].month == 9


def test_new_snapshot_is_sealed_against_later_writes(env):
    env["go"](github="no")
    from hscore.researcher import Researcher
    res = Researcher(env["cfg"], "S20990603", cache_dir=env["cache"])
    assert res.offline and res.sealed
    with pytest.raises(SnapshotSealed):
        res.cache.write_json({}, "evidence", f"{A}.json")
