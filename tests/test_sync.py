"""The sync procedure for the shared copy (scripts/sync_shared.py), against a local bare repository."""
import json
import subprocess

import openpyxl
import pytest

from hscore import share
from hscore.export import COLUMNS, write_xlsx
from hscore.reference_sheet import eval_ids, is_pipeline_copy, load_reference, tuning_set
from hscore.schema import Record

SECRET = "s3cr3t-value-for-the-test-0123"
LOCAL_ONLY_SHEETS = ("data/reference/reference_scoring_sheet_scored_v2.0_frozen.xlsx",
                     "data/reference/reference_scoring_sheet_corrected_2026-11-13.xlsx")


def sh(cwd, *args):
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True).stdout


def write(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


@pytest.fixture
def repos(tmp_path, monkeypatch, refs):
    for k in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{k}_NAME", "test")
        monkeypatch.setenv(f"GIT_{k}_EMAIL", "test@example.invalid")
    tuning = tuning_set(refs)[0].cve
    local, remote, clone = tmp_path / "local", tmp_path / "remote.git", tmp_path / "clone"
    subprocess.run(["git", "init", "-q", "-b", "main", str(local)], check=True)
    for rel, text in {"src/hscore/x.py": "X = 1\n", "tests/test_x.py": "def test_x():\n    pass\n",
                      "config.yaml": "a: 1\n", "README.md": "# shared\n", "data/rubric/r.md": "rubric\n",
                      "data/mitre/m.txt": "cwe\n", "data/corpus/c.txt": "CVE-2020-0001\n",
                      "data/fewshot/examples_v2.json": json.dumps({"cve": tuning}),
                      "notes.txt": "not allowlisted\n",
                      share.SHEET: "THE FULL SHEET (never copied)", "cache/a.json": "{}", "state/s.json": "{}",
                      "output/run/calls.jsonl": "raw", "review/q.xlsx": "q", "exports/e.tar.gz": "e",
                      ".env": f"LLM_API_KEY={SECRET}\n", **{p: "LOCAL-ONLY SHEET" for p in LOCAL_ONLY_SHEETS}}.items():
        write(local, rel, text)
    sh(local, "add", "-f", ".")  # even files a .gitignore would hide are tracked here: the allowlist must hold
    sh(local, "commit", "-q", "-m", "local")
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(remote)], check=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(clone)], check=True)
    write(clone, "README.md", "first\n")
    sh(clone, "add", ".")
    sh(clone, "commit", "-q", "-m", "first")
    sh(clone, "remote", "add", "origin", str(remote))
    sh(clone, "push", "-q", "-u", "origin", "main")
    return local, remote, clone


def prepare(cfg, local, clone, remote):
    return share.prepare(local, clone, str(remote), cfg.path(cfg.inputs.reference_sheet), [SECRET])


def test_file_selection():
    for p in ("src/hscore/llm.py", "scripts/run_corpus.py", "tests/test_core.py", "config.yaml", ".gitignore",
              "data/rubric/H-SCORE_rubric_v2.md", "data/fewshot/quote_fixes.csv", "data/mitre/cwec_v4.20.xml.zip",
              "data/corpus/corpus.txt", "requirements-lock.txt", ".env.example"):
        assert share.allowed(p), p
    for p in (share.SHEET, "data/reference/other.xlsx", "cache/x", "state/results.sqlite", "output/r/calls.jsonl",
              "review/queue.xlsx", "exports/snapshot.tar.gz", ".env", "src/.env", "prod.env", "notes.txt",
              "data/other/x.csv", ".venv/bin/python", *LOCAL_ONLY_SHEETS):
        assert not share.allowed(p), p


def test_local_only_sheets_are_gitignored(cfg):
    """Only the pipeline's input sheet may be tracked under data/reference/ (checked against this repo's .gitignore)."""
    def ignored(rel):
        return subprocess.run(["git", "-C", str(cfg.path(".")), "check-ignore", "-q", "--no-index", rel]).returncode == 0
    for p in LOCAL_ONLY_SHEETS + ("data/reference/any_other_copy.xlsx",):
        assert ignored(p), p
    assert not ignored(share.SHEET)


def test_pipeline_reads_only_the_configured_sheet(cfg):
    """Few-shot build, leak guard, runs and pins all read cfg.inputs.reference_sheet; no code names another sheet."""
    assert cfg.inputs.reference_sheet == share.SHEET
    for p in sorted(cfg.path("src").rglob("*.py")) + sorted(cfg.path("scripts").rglob("*.py")):
        text = p.read_text(encoding="utf-8")
        assert "v2.0_frozen" not in text and "sheet_corrected" not in text, p


def test_a_spreadsheet_outside_data_reference_is_refused(cfg, repos):
    local, remote, clone = repos
    write(local, "tests/fixtures/renamed_copy.xlsx", "a copied sheet")  # e.g. a local-only sheet under another name
    sh(local, "add", "-f", ".")
    sh(local, "commit", "-q", "-m", "copy")
    with pytest.raises(share.SyncError, match="is a spreadsheet"):
        prepare(cfg, local, clone, remote)
    assert sh(clone, "status", "--porcelain") == ""


def test_prepare_shows_then_push_commits_exactly_that(cfg, repos):
    local, remote, clone = repos
    out = prepare(cfg, local, clone, remote)
    files = set(sh(clone, "ls-files").split())
    assert files == {"README.md", "config.yaml", "src/hscore/x.py", "tests/test_x.py", "data/rubric/r.md",
                     "data/mitre/m.txt", "data/corpus/c.txt", "data/fewshot/examples_v2.json", share.SHEET}
    for p in ("cache", "state", "output", "review", "exports", ".env", "notes.txt"):
        assert not (clone / p).exists(), p
    sheet = load_reference(clone / share.SHEET)  # regenerated as the pipeline copy, not the local file
    assert is_pipeline_copy(sheet) and sum(c.redacted for c in sheet) == len(eval_ids(sheet)) == 85
    assert out["changed"] and "README.md" in out["status"] and share.SHEET in out["status"] and out["diff"]
    assert len(sh(remote, "log", "--oneline", "main").splitlines()) == 1  # nothing committed or pushed yet
    assert SECRET not in out["diff"]
    share.push(clone, "sync")
    assert len(sh(remote, "log", "--oneline", "main").splitlines()) == 2
    assert set(sh(remote, "ls-tree", "-r", "--name-only", "main").split()) == files
    # the sheet is regenerated each time; same content keeps the same bytes, so a re-run has nothing to push
    assert not prepare(cfg, local, clone, remote)["changed"]
    # a file removed locally is removed from the shared copy
    sh(local, "rm", "-q", "data/mitre/m.txt")
    sh(local, "commit", "-q", "-m", "rm")
    out = prepare(cfg, local, clone, remote)
    assert out["status"].split() == ["D", "data/mitre/m.txt"]
    assert prepare(cfg, local, clone, remote)["status"] == out["status"]  # step 1 again without pushing
    write(clone, "notes.md", "edited by hand\n")  # a change the script did not make is not discarded
    (clone / ".git" / share.PENDING).unlink()  # as if the clone had been changed outside this script
    with pytest.raises(share.SyncError, match="did not make"):
        prepare(cfg, local, clone, remote)
    assert (clone / "notes.md").exists()


def test_refusals_leave_the_clone_at_its_last_commit(cfg, repos, refs):
    local, remote, clone = repos
    with pytest.raises(share.SyncError, match="nothing prepared"):
        share.push(clone, "sync")
    write(local, "config.yaml", "a: 2\n")  # uncommitted local change
    with pytest.raises(share.SyncError, match="uncommitted"):
        prepare(cfg, local, clone, remote)
    write(local, "config.yaml", f"key: {SECRET}\n")  # a key in a shared file
    sh(local, "commit", "-q", "-am", "oops")
    with pytest.raises(share.SyncError, match="config.yaml contains a secret"):
        prepare(cfg, local, clone, remote)
    assert sh(clone, "status", "--porcelain") == "" and (clone / "README.md").read_text() == "first\n"
    write(local, "config.yaml", "a: 1\n")
    write(local, "data/fewshot/examples_v2.json", json.dumps({"cve": sorted(eval_ids(refs))[0]}))
    sh(local, "commit", "-q", "-am", "eval row in the few-shot file")
    with pytest.raises(share.SyncError, match="names eval CVEs"):
        prepare(cfg, local, clone, remote)
    assert sh(clone, "status", "--porcelain") == ""
    sh(local, "checkout", "-q", "HEAD~2", "--", "data/fewshot/examples_v2.json")
    sh(local, "commit", "-q", "-am", "fixed")
    prepare(cfg, local, clone, remote)
    write(clone, "src/hscore/x.py", "X = 2\n")  # changed after the file list was shown
    with pytest.raises(share.SyncError, match="changed after"):
        share.push(clone, "sync")
    assert len(sh(remote, "log", "--oneline", "main").splitlines()) == 1


def test_results_xlsx(tmp_path):
    recs = [Record(cve="CVE-2020-0002", status="ok"), Record(cve="CVE-2020-0001", status="failed", failure="x")]
    path = tmp_path / "results.xlsx"
    assert write_xlsx(recs, path) == 2
    rows = list(openpyxl.load_workbook(path)["Results"].iter_rows(values_only=True))
    assert list(rows[0]) == COLUMNS and len(COLUMNS) == 53
    assert [r[0] for r in rows[1:]] == ["CVE-2020-0001", "CVE-2020-0002"]
    assert rows[1][COLUMNS.index("failure")] == "x"
