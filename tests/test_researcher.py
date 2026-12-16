"""Phase 2: the Researcher against a fake web (no network)."""
import json

import httpx
import pytest

from hscore.researcher import Researcher, classify, extract_text, html_to_text, make_excerpts, units

CVE, REJ = "CVE-2099-0001", "CVE-2099-0002"
FAKE_NVD_KEY, FAKE_GH_TOKEN = "nvd-SECRET-key-0123456789", "ghp_SECRETtoken0123456789"

ADVISORY = """<html><head><title>Advisory</title><script>var x = "ignore me";</script></head><body>
<h1>ACME Router X1000 debug console</h1>
<p>The <b>ACME</b> Router X1000 exposes a UART console on the mainboard (CVE-2099-0001).
We opened the case and obtained a root shell.</p>
<h2>Solution</h2><p>Update to firmware 2.0.1, which disables the console.</p>
<h2>Disclosure Timeline</h2><ul><li>2099-01-01: vendor notified</li><li>2099-02-01: fix released</li></ul>
</body></html>"""
FILLER = "".join(f"<p>Unrelated paragraph number {i} about something else entirely, with padding words.</p>" for i in range(400))
LONG = ADVISORY.replace("</body>", FILLER + "</body>")


def nvd_cve(cve, status="Analyzed", refs=()):
    return {"id": cve, "sourceIdentifier": "psirt@acme.example", "published": "2099-01-01T00:00:00.000",
            "lastModified": "2099-03-01T00:00:00.000", "vulnStatus": status,
            "descriptions": [{"lang": "en", "value": "ACME Router X1000 allows a physically proximate attacker to get a shell."}],
            "metrics": {"cvssMetricV31": [
                {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
                    "version": "3.1", "vectorString": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "baseScore": 6.8, "baseSeverity": "MEDIUM"}},
                {"source": "psirt@acme.example", "type": "Secondary", "cvssData": {
                    "version": "3.1", "vectorString": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C",
                    "baseScore": 6.8, "baseSeverity": "MEDIUM"}}]},
            "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-1191"}]}],
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:o:acme:router_x1000_firmware:*:*:*:*:*:*:*:*",
                 "versionEndExcluding": "2.0.1"}]}]}],
            "references": [{"url": u, "source": "psirt@acme.example", "tags": t} for u, t in refs]}


REFS = [("https://acme.example/advisory", ["Vendor Advisory"]),
        ("https://acme.example/long", ["Exploit", "Third Party Advisory"]),
        ("https://gone.example/paper", []),
        ("https://blocked.example/post", ["Exploit"]),
        ("https://acme.example/tool.zip", []),
        ("https://acme.example/portal", []),
        ("https://acme.example/blank", []),
        ("https://github.com/nvdlinked/tool/blob/main/poc.c", ["Exploit"]),
        ("https://acme.example/news/2099/acme-x1000-advisory", [])]


# name: (description, stars, fork, README)
GH_REPOS = {
    "alice/x1000-uart-poc": ("Root shell on the ACME X1000", 50, False, f"# PoC for {CVE}\n" + "Run exploit.py against the UART console. " * 5),
    "bob/forked-poc": (f"{CVE} poc", 99, True, f"{CVE}"),
    "carol/near-miss": ("notes", 70, False, f"This is about {CVE}2 and {CVE}99, different bugs."),
    "dave/cve-list": (f"all the things {CVE}", 500, False, f"{CVE}"),
    "erin/security-notes": ("my notes", 60, False, f"{CVE} " + " ".join(f"CVE-2098-{i:04d}" for i in range(30))),
    "gina/acmelib-copy": ("ACME crypto library", 40, False, f"Release notes: fixed {CVE} in 2.0.1. " * 3),
    "hana/router-notes": ("misc notes", 45, False, f"# Router notes\n\nSomewhere deep in the text: {CVE} is mentioned once. " * 2),
    "ivan/x1000-writeup": ("writeup", 44, False, f"# {CVE} and friends\n\nAlso CVE-2098-0001, CVE-2098-0002 and CVE-2098-0003."),
    "nvdlinked/tool": ("a tool", 1, False, "No identifier in this README at all."),
    "frank/acme-tools": (f"Tools for {CVE.lower()}", 10, False, "No identifier here, but usage notes. " * 10),
}


class Web:
    def __init__(self):
        self.calls = []

    def __call__(self, req: httpx.Request):
        url = str(req.url)
        self.calls.append(url)
        host, path = req.url.host, req.url.path
        html = lambda body, status=200: httpx.Response(status, content=body.encode(), headers={"content-type": "text/html"})
        if host == "services.nvd.nist.gov":
            assert req.headers["apikey"] == FAKE_NVD_KEY
            cve = req.url.params["cveId"]
            rec = nvd_cve(cve, "Rejected") if cve == REJ else nvd_cve(cve, refs=REFS)
            return httpx.Response(200, json={"vulnerabilities": [{"cve": rec}]})
        if host == "cveawg.mitre.org":
            return httpx.Response(200, json={
                "cveMetadata": {"assignerShortName": "acme"},
                "containers": {"cna": {"affected": [{"vendor": "ACME", "product": "Router X1000", "versions": []}],
                                       "references": [{"url": "https://acme.example/advisory"}]},
                               "adp": [{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [
                                   {"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "poc"}]}}}]}]}})
        if host == "www.cisa.gov":
            return httpx.Response(200, json={"catalogVersion": "2099.01.01", "dateReleased": "2099-01-01T00:00:00Z",
                                             "count": 1, "vulnerabilities": [{"cveID": CVE, "dateAdded": "2099-02-02"}]})
        if host == "gitlab.com" and path.endswith("files_exploits.csv"):
            return httpx.Response(200, content=(
                "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url\n"
                f"4242,exploits/hardware/local/4242.py,\"ACME Router X1000 - Root Shell\",2099-02-10,x,local,hardware,,2099-02-10,,1,{CVE};OSVDB-1,,,,,\n").encode())
        if host == "gitlab.com":
            return httpx.Response(200, content=b"#!/usr/bin/env python\n# Exploit for ACME Router X1000 CVE-2099-0001\n" + b"print('step')\n" * 30,
                                  headers={"content-type": "text/plain"})
        if host == "api.github.com":
            assert req.headers["authorization"] == f"Bearer {FAKE_GH_TOKEN}"
            if path == "/search/repositories":
                assert req.url.params["q"] == f'"{CVE}" in:name,description,readme fork:false'
                assert req.url.params["sort"] == "stars"
                return httpx.Response(200, json={"total_count": len(GH_REPOS), "items": [
                    {"full_name": n, "html_url": f"https://github.com/{n}", "description": d,
                     "stargazers_count": st, "fork": fork, "created_at": "2099-01-01", "pushed_at": "2099-01-02"}
                    for n, (d, st, fork, _) in GH_REPOS.items()]})
            name = "/".join(path.split("/")[2:4])
            if path.endswith("/readme"):
                return httpx.Response(200, content=GH_REPOS[name][3].encode())
            if "/git/trees/" in path:
                if name == "gina/acmelib-copy":  # a whole library re-uploaded, not flagged as a fork
                    return httpx.Response(200, json={"tree": [{"path": f"src/f{i}.c", "type": "blob", "size": 10} for i in range(1500)]})
                return httpx.Response(200, json={"tree": [{"path": "README.md", "type": "blob", "size": 100},
                                                          {"path": "exploit.py", "type": "blob", "size": 900}]})
            return httpx.Response(200, json={"full_name": name, "description": GH_REPOS[name][0],
                                             "default_branch": "main", "stargazers_count": GH_REPOS[name][1]})
        if host == "web.archive.org" and "acme-x1000-advisory" in url:
            if "/web/20990101000000id_/" not in url:  # only the capture closest to the publication date exists
                return html("no capture", 404)
            return html(ADVISORY.replace("ACME Router X1000 debug console", "Archived ACME advisory of 2099-01-01"))
        if host == "web.archive.org" and "lists.example" in url:  # nearest capture: the site's recorded block page
            assert "hscore-research" in req.headers["user-agent"]
            if path == "/cdx/search/cdx":
                assert req.url.params["filter"] == "statuscode:200"
                rows = [] if "nothing" in url else [["timestamp"], ["20200301000000"], ["20200501000000"]]
                return httpx.Response(200, json=rows)
            for ts in ("20200301000000", "20200501000000"):
                if f"/web/{ts}id_/" in url:
                    return html(ADVISORY.replace("ACME Router X1000 debug console", f"Archived list message {ts}"))
            if "/web/20260101000000id_/" in url:
                return html("<html><body>Access Denied</body></html>", 403)
            return httpx.Response(302, headers={"location": "https://web.archive.org/web/20260101000000id_/" + url.split("id_/", 1)[1]})
        if host == "lists.example":
            return html("<html><body>Access Denied</body></html>", 403)
        if host == "web.archive.org":
            assert "hscore-research" in req.headers["user-agent"]
            if "blocked.example" not in url:
                return html("no capture", 404)
            if "/web/20980101000000id_/" not in url:  # redirect to the capture the archive has
                return httpx.Response(302, headers={"location": "https://web.archive.org/web/20980101000000id_/https://blocked.example/post"})
            return html(ADVISORY.replace("ACME Router X1000 debug console", "Archived copy of the blocked post"))
        if host == "gone.example":
            return html("<html><body>Not Found</body></html>", 404)
        if host == "blocked.example":
            return html("<html><body>Access Denied</body></html>", 403)
        if path == "/advisory":
            return html(ADVISORY)
        if path == "/news/2099/acme-x1000-advisory":  # the document moved; the site sends readers to its home page
            return httpx.Response(301, headers={"location": "https://acme.example/"})
        if path == "/":
            return html("<html><body>" + "<p>ACME home page: products, support, news and careers.</p>" * 20 + "</body></html>")
        if path == "/long":
            return html(LONG)
        if path == "/tool.zip":
            return httpx.Response(200, content=b"PK\x03\x04\x00\x00\x00binary", headers={"content-type": "application/zip"})
        if path == "/portal":
            return httpx.Response(302, headers={"location": "https://acme.example/login?next=/portal"})
        if path == "/login":
            return html("<html><body>" + "Please sign in to continue. " * 20 + "</body></html>")
        if path == "/blank":
            return html("<html><body><div id='app'></div></body></html>")
        return html("nope", 404)


@pytest.fixture
def make(cfg, tmp_path, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", FAKE_NVD_KEY)
    monkeypatch.setenv("GITHUB_TOKEN", FAKE_GH_TOKEN)
    web = Web()

    def _make(**kw):
        return Researcher(cfg, "S-test", cache_dir=tmp_path / "cache", transport=httpx.MockTransport(web),
                          sleep=lambda s: None, **kw)
    return _make, web, tmp_path / "cache"


def by_url(ev):
    return {r.url: r for r in ev.references}


def test_evidence_contents(make):
    mk, web, _ = make
    ev = mk().research(CVE)
    assert not ev.rejected and ev.snapshot_id == "S-test" and ev.problems == []
    assert ev.nvd.vuln_status == "Analyzed" and ev.nvd.last_modified.startswith("2099-03-01")
    assert ev.nvd.cvss_v3 == {"version": "3.1", "base_score": 6.8, "band": "Medium", "source": "nvd@nist.gov",
                              "vector": "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
    cna = [c for c in ev.nvd.cvss if c.source_kind == "cna"]
    assert cna and cna[0].exploit_maturity == "P" and cna[0].remediation_level == "O"
    assert [c["id"] for c in ev.nvd.cwes] == ["CWE-1191"]
    assert ev.nvd.cpe[0].version_end_excluding == "2.0.1" and ev.nvd.vendors == ["acme"]
    assert ev.kev.listed and ev.kev.date_added == "2099-02-02" and ev.kev.catalog_version == "2099.01.01"
    assert ev.capec_context["text"].startswith("CAPEC: ") and "CWE-1191 direct" in ev.capec_context["text"]
    assert ev.cve_record.ssvc_exploitation == "poc"
    assert ev.pointers.nvd_exploit_tagged == ["https://acme.example/long", "https://blocked.example/post",
                                              "https://github.com/nvdlinked/tool/blob/main/poc.c"]
    assert ev.pointers.exploitdb[0]["id"] == "4242"
    assert [r.id for r in ev.references] == [f"R{i}" for i in range(1, len(ev.references) + 1)]


def test_readable_flags_and_reasons(make):
    mk, _, _ = make
    refs = by_url(mk().research(CVE))
    reason = lambda u: (refs[u].page.readable, refs[u].page.unreadable_reason)
    assert reason("https://acme.example/advisory") == (True, "")
    assert reason("https://gone.example/paper") == (False, "404")
    assert reason("https://acme.example/tool.zip") == (False, "binary")
    assert reason("https://acme.example/portal") == (False, "login")
    assert reason("https://acme.example/blank") == (False, "empty")
    blocked = refs["https://blocked.example/post"].page  # recovered from the web archive, and flagged
    assert blocked.readable and blocked.via_archive and blocked.http_status == 403
    assert blocked.archive_url.startswith("https://web.archive.org/web/20980101000000/")
    edb = refs["https://www.exploit-db.com/exploits/4242"]
    assert edb.origin == "exploit-db" and edb.page.readable and "Exploit for ACME" in edb.excerpts[0].text
    for r in refs.values():
        assert r.page.fetched.endswith("Z") and (r.page.sha256 or r.page.http_status is None or not r.page.readable)
        assert bool(r.excerpts) == r.page.readable


def test_excerpts_are_verbatim_with_offsets(make):
    mk, _, cache = make
    res = mk()
    ev = res.research(CVE)
    n = 0
    for r in ev.references:
        text = res.cache.get_text(r.page.sha256) if r.page.readable else ""
        for e in r.excerpts:
            assert text[e.start:e.end] == e.text and e.text.strip()
            n += 1
    assert n >= 4
    short = by_url(ev)["https://acme.example/advisory"].excerpts
    assert len(short) == 1 and short[0].kind == "full-text" and "ignore me" not in short[0].text
    assert "The ACME Router X1000 exposes a UART console on the mainboard (CVE-2099-0001)." in short[0].text
    long = by_url(ev)["https://acme.example/long"].excerpts
    kinds = "+".join(e.kind for e in long)
    assert "cve-id" in kinds and "section:solution" in kinds and "section:disclosure" in kinds
    assert any("Update to firmware 2.0.1" in e.text for e in long)
    assert sum(len(e.text) for e in long) <= res.rc.excerpt_chars_per_reference


def test_rerun_uses_cache_and_gives_identical_evidence(make):
    mk, web, cache = make
    first = mk()
    ev1 = first.research(CVE)
    assert first.network_calls > 10
    files1 = {p: p.read_bytes() for p in sorted(cache.rglob("*")) if p.is_file()}
    calls_before = len(web.calls)

    second = mk()
    ev2 = second.research(CVE)
    assert second.network_calls == 0 and len(web.calls) == calls_before
    assert ev2.evidence_sha256 == ev1.evidence_sha256 == ev2.compute_hash()
    assert ev2 == ev1 == second.load_evidence(CVE)
    files2 = {p: p.read_bytes() for p in sorted(cache.rglob("*")) if p.is_file()}
    assert files1 == files2  # nothing in the cache changed, byte for byte
    assert [(r.url, r.page.sha256, r.page.fetched) for r in ev1.references] == \
           [(r.url, r.page.sha256, r.page.fetched) for r in ev2.references]

    from hscore.snapshot import SnapshotSealed
    with pytest.raises(SnapshotSealed, match="never writes into an existing snapshot"):
        mk(refresh=True)  # --refresh-evidence on an existing snapshot is refused
    assert {p: p.read_bytes() for p in sorted(cache.rglob("*")) if p.is_file()} == files1
    third = Researcher(first.cfg, "S-test-2", cache_dir=cache, transport=httpx.MockTransport(web),
                       sleep=lambda s: None, refresh=True)
    third.research(CVE)
    assert third.network_calls > 10  # --refresh-evidence into a NEW snapshot really re-fetches
    assert {p: p.read_bytes() for p in sorted((cache / "snapshots" / "S-test").rglob("*")) if p.is_file()} == \
        {p: b for p, b in files1.items() if "snapshots/S-test/" in p.as_posix()}  # the first snapshot is untouched


def test_rejected_cve_stops_at_nvd(make):
    mk, web, _ = make
    res = mk()
    ev = res.research(REJ)
    assert ev.rejected and ev.nvd.vuln_status == "Rejected" and ev.references == []
    assert all("nvd.nist.gov" in c for c in web.calls)  # nothing else was fetched


def test_secrets_never_reach_the_cache(make):
    mk, _, cache = make
    mk().research(CVE)
    for p in cache.rglob("*"):
        if p.is_file():
            data = p.read_bytes()
            assert FAKE_NVD_KEY.encode() not in data and FAKE_GH_TOKEN.encode() not in data


def test_text_extraction_and_units():
    text = html_to_text(b"<p>One <b>bold</b> word.</p><p>Second line<br>third</p><script>x()</script>")
    assert text == "One bold word.\n\nSecond line\nthird"
    assert extract_text(b"\x00\x01\x02binary", "application/octet-stream") == (None, "binary")
    assert extract_text(b"plain  text\r\nhere", "text/plain")[0] == "plain text\nhere"
    long_line = "First sentence here. " * 30
    us = units("short line\n" + long_line)
    assert us[0] == (0, 10) and len(us) > 20
    assert all("\n" not in ("short line\n" + long_line)[a:b] for a, b in us)


def test_classify_reasons():
    ok_text = "word " * 100
    assert classify(200, "u", "u", ok_text, "") == (True, "")
    assert classify(404, "u", "u", ok_text, "") == (False, "404")
    assert classify(410, "u", "u", ok_text, "") == (False, "removed")
    assert classify(403, "u", "u", ok_text, "") == (False, "blocked")
    assert classify(401, "u", "u", ok_text, "") == (False, "login")
    assert classify(500, "u", "u", ok_text, "") == (False, "error")
    assert classify(None, "u", "u", None, "dns: ConnectError") == (False, "removed")
    assert classify(None, "u", "u", None, "timeout: ReadTimeout") == (False, "error")
    assert classify(200, "u", "u", None, "") == (False, "binary")
    assert classify(200, "u", "u", "Just a moment... " * 5, "") == (False, "blocked")
    assert classify(200, "u", "u", "Sorry, the page you requested could not be found. " * 3, "") == (False, "removed")
    assert classify(200, "u", "u", "tiny", "") == (False, "empty")


def test_excerpt_fallback_when_nothing_matches():
    text = "\n".join(f"Line {i} of nothing relevant at all here." for i in range(2000))
    ex = make_excerpts(text, "CVE-2099-9999", ["zzzz"], 5000)
    assert ex == [("full-text-truncated", 0, 5000)]
    assert make_excerpts("", "CVE-2099-9999", [], 5000) == []


def test_github_search_rules(make):
    mk, web, _ = make
    ev = mk().research(CVE)
    p = ev.pointers
    kept = {g["full_name"]: g["kept_because"] for g in p.github}
    assert list(kept) == ["alice/x1000-uart-poc", "hana/router-notes", "frank/acme-tools", "nvdlinked/tool"]  # by stars
    assert kept["nvdlinked/tool"] == "linked from the NVD record"      # rule 1: always kept, whatever its README says
    assert kept["hana/router-notes"] == "exact CVE ID in README"        # the ID anywhere in the README is enough
    assert kept["frank/acme-tools"] == "exact CVE ID in description"
    assert p.github_counts == {"found": 10, "examined": 10, "kept": 4, "kept_nvd_linked": 1, "skipped_fork": 1,
                               "skipped_no_exact_id": 1, "skipped_too_many_cves": 2, "skipped_aggregator": 1,
                               "skipped_large_project": 1, "skipped_over_limit": 0}
    r = {g["full_name"]: g["reason"] for g in p.github_skipped}  # every dropped repository, with its reason
    assert r == {"bob/forked-poc": "fork",
                 "carol/near-miss": "the exact CVE ID is not in the name, description or README",
                 "dave/cve-list": "aggregator: name/description matches 'cve-list'",
                 "erin/security-notes": "the README names 31 distinct CVE IDs (limit 3)",
                 "ivan/x1000-writeup": "the README names 4 distinct CVE IDs (limit 3)",
                 "gina/acmelib-copy": "copy of a large project: 1500 files"}
    assert len(p.github) + len(p.github_skipped) == p.github_counts["found"]
    refs = by_url(ev)
    repo = refs["https://github.com/alice/x1000-uart-poc"]
    assert repo.origin == "github-search" and repo.page.readable
    text = repo.excerpts[0].text
    assert "Files (2):" in text and "- exploit.py (900 bytes)" in text and "----- README -----" in text
    for dropped in r:
        assert f"https://github.com/{dropped}" not in refs


def test_github_search_keeps_at_most_five(cfg, make, monkeypatch):
    mk, _, _ = make
    extra = {f"user{i}/poc{i}": ("poc", 200 + i, False, f"Exploit for {CVE}. " * 20) for i in range(8)}
    monkeypatch.setitem(GH_REPOS, "placeholder/x", ("x", 0, False, "x"))
    for k, v in extra.items():
        monkeypatch.setitem(GH_REPOS, k, v)
    ev = mk().research(CVE)
    assert [g["full_name"] for g in ev.pointers.github] == [f"user{i}/poc{i}" for i in (7, 6, 5, 4, 3)] + ["nvdlinked/tool"]
    c = ev.pointers.github_counts
    assert c["kept"] == 6 and c["kept_nvd_linked"] == 1  # five by the rules, plus the NVD-linked one beyond the limit
    assert c["skipped_over_limit"] == len([g for g in ev.pointers.github_skipped if g["reason"].startswith("not examined")]) > 0
    assert len(ev.pointers.github) + len(ev.pointers.github_skipped) == c["found"]  # nothing dropped silently


def test_github_search_requires_token(make, monkeypatch):
    from hscore.config import ConfigError
    mk, _, _ = make
    monkeypatch.setenv("GITHUB_TOKEN", "")
    with pytest.raises(ConfigError, match="GITHUB_TOKEN"):
        mk().research(CVE)


def test_redirect_to_index_reads_the_archive_capture_nearest_publication(make):
    mk, web, _ = make
    ev = mk().research(CVE)
    p = by_url(ev)["https://acme.example/news/2099/acme-x1000-advisory"].page
    assert p.readable and p.via_archive and p.http_status == 200 and p.final_url == "https://acme.example/"
    assert p.archive_timestamp == "20990101000000"  # the NVD record was published on 2099-01-01
    assert p.archive_url == "https://web.archive.org/web/20990101000000/https://acme.example/news/2099/acme-x1000-advisory"
    assert "redirect-to-index" in p.detail and "closest to the publication date 2099-01-01" in p.detail
    archive_calls = [c for c in web.calls if "web.archive.org" in c and "acme-x1000-advisory" in c]
    assert archive_calls and all("acme.example/news/2099/acme-x1000-advisory" in c for c in archive_calls)  # same URL only


def test_redirect_to_index_rule():
    from hscore.researcher import redirect_to_index as r
    assert r("https://research.nccgroup.com/2022/11/17/cve-2022-45163/", "https://www.nccgroup.com/research/")
    assert r("https://a.example/docs/advisory-1.html", "https://a.example/")
    assert not r("http://a.example/docs/advisory-1.html", "https://a.example/docs/advisory-1.html")      # http -> https
    assert not r("https://a.example/docs/advisory-1.html", "https://a.example/new/docs/advisory-1.html")  # moved, same doc
    assert not r("https://nxp.com", "https://www.nxp.com/")                                              # a home page itself
    assert not r("http://ps.example/files/167482/x.html", "https://ps.example/_pow?return=/files/167482/x.html")  # bot check
    assert not r("https://vuldb.com/?id.342800", "https://vuldb.com/vuln/342800")
    assert r("https://www.securitytracker.com/id/1036435", "https://www.securitytracker.com/lander")         # parked domain
    assert r("https://a.example/security/advisories/adv-2021-7", "https://a.example/security/advisories")   # ancestor
    assert not r("https://www.qualcomm.com/company/product-support/supported-products/security-bulletins/april-2022-bulletin",
                 "https://docs.qualcomm.com/securitybulletin/april-2022-bulletin")                          # moved document
    assert not r("https://a.example/support/kb/article/12345", "https://a.example/kb-12345.html")


# ---- headless-browser render of "empty" pages (a real Chromium against a local server) ------------
def _local_site():
    import http.server
    import socketserver
    import threading
    text = "ACME X1000 security advisory. " * 20
    pages = {
        "/js": "<html><body><div id='app'></div><script>document.getElementById('app').innerText = "
               + repr(text) + ";</script></body></html>",
        "/challenge": "<html><head><title>I Challenge Thee</title></head><body><script>/* proof of work */</script>"
                      "</body></html>",
        "/login": "<html><body><div id='a'></div><script>document.getElementById('a').innerText = "
                  "'Please sign' + ' in to continue reading this advisory.';</script></body></html>",  # only after JS
        "/login-raw": "<html><body><p>Please sign in to continue.</p></body></html>",
    }

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = pages.get(self.path, "nope").encode()
            self.send_response(200 if self.path in pages else 404)
            self.send_header("content-type", "text/html")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = socketserver.TCPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}", text


def test_render_empty_pages_with_headless_chromium(cfg, tmp_path):
    pytest.importorskip("playwright.sync_api")
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            p.chromium.launch(headless=True).close()
    except Exception as e:
        pytest.skip(f"Chromium not installed: {e}")
    srv, base, text = _local_site()
    try:
        c = cfg.model_copy(deep=True)
        c.researcher.use_web_archive = False
        res = Researcher(c, "S-render", cache_dir=tmp_path / "cache", sleep=lambda s: None)
        js = res.page(base + "/js")
        assert js.readable and js.rendered and js.render_attempted and js.render_s is not None
        assert "headless Chromium" in js.render_note and res.cache.get_text(js.sha256).startswith("ACME X1000")
        ch = res.page(base + "/challenge")
        assert not ch.readable and ch.unreadable_reason == "blocked" and not ch.render_attempted  # never solved
        assert "bot challenge" in ch.detail
        lw = res.page(base + "/login")
        assert not lw.readable and lw.unreadable_reason == "blocked" and lw.render_attempted
        assert "login or paywall" in lw.render_note
        raw = res.page(base + "/login-raw")
        assert raw.unreadable_reason == "blocked" and not raw.render_attempted and "login or paywall" in raw.detail
        again = Researcher(c, "S-render", cache_dir=tmp_path / "cache", sleep=lambda s: None)
        assert again.page(base + "/js") == js and again.network_calls == 0  # cached, rendered once
    finally:
        srv.shutdown()


def test_archive_fallback_skips_a_recorded_block_page(make):
    """The archive's capture nearest the date is a recording of the site's own 403 page; the capture
    closest to that date that the archive recorded with status 200 is read instead."""
    from hscore.researcher import ARCHIVE_RULE
    mk, web, _ = make
    r = mk()
    p = r.page("https://lists.example/msg1")
    assert p.readable and p.via_archive and p.http_status == 403 and p.archive_rule == ARCHIVE_RULE
    assert p.archive_timestamp == "20200501000000"  # of the two 200 captures, the one closer to the snapshot date
    assert "Archived list message 20200501000000" in r.cache.get_text(p.sha256)
    assert not any("lists.example" in c and "20200301000000" in c for c in web.calls)  # the first readable one wins
    q = r.page("https://lists.example/nothing")  # no capture recorded with status 200: stays blocked
    assert not q.readable and q.unreadable_reason == "blocked" and q.archive_rule == ARCHIVE_RULE


def test_pages_cached_under_an_older_archive_rule_are_tried_once_more(make):
    mk, web, _ = make
    r = mk()
    url = "https://lists.example/msg2"
    key = r.cache.page_key(url)
    old = {"url": url, "fetched": "2026-11-01T00:00:00Z", "http_status": 403, "final_url": url,
           "readable": False, "unreadable_reason": "blocked"}  # written before archive_rule existed
    r.cache.write_json(old, "pages", key)
    n = len(web.calls)
    assert r.page(url).readable and len(web.calls) > n
    n = len(web.calls)
    assert r.page(url).readable and len(web.calls) == n  # cached now, under the current rule
    gone = "https://gone.example/x"  # a 404 with no archive copy under the current rule is not fetched again
    r.page(gone)
    n = len(web.calls)
    assert not r.page(gone).readable and len(web.calls) == n
