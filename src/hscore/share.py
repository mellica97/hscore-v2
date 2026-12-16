"""Sync the shared GitHub copy from the maintainer's local repository.

Only allowlisted, git-tracked files of a clean local repository are copied. The reference sheet is
always regenerated as the pipeline copy and the full sheet is never copied. cache/, state/, output/,
review/, exports/ and .env never are either. Two steps: `prepare()` stages the change in the clone
and records what was shown; `push()` commits and pushes exactly that, and refuses if anything changed
in between.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Optional

import openpyxl

from .config import SECRET_ENV_NAMES
from .reference_sheet import eval_ids, is_pipeline_copy, load_forbidden_text, load_reference, make_pipeline_copy

ALLOW_FILES = (".env.example", ".gitignore", ".python-version", "README.md", "config.yaml", "pyproject.toml",
               "requirements.txt", "requirements-lock.txt", "pipeline_rebuild_instructions.md")
ALLOW_DIRS = ("src/", "scripts/", "tests/", "data/rubric/", "data/fewshot/", "data/mitre/", "data/corpus/")
NEVER = ("data/reference/", "cache/", "state/", "output/", "review/", "exports/", ".venv/", ".git/",
         "state_", "cache_")  # also any copy of state/ or cache/, such as state_refresh_test/ and cache_refresh_test/
SHEET = "data/reference/reference_scoring_sheet_scored.xlsx"
# Nothing else under data/reference/ is ever copied (NEVER), e.g. the local-only frozen and corrected sheets,
# and no spreadsheet other than the regenerated SHEET may be staged anywhere, so a renamed copy is refused too.
SPREADSHEETS = (".xlsx", ".xlsm", ".xls", ".xltx", ".xltm", ".ods")
PENDING = "hscore-sync-pending.json"
GH_CREDENTIALS = ["-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential"]


class SyncError(Exception):
    pass


def _remote_env() -> dict:
    """GitHub access uses the gh login only: the .env keys (GITHUB_TOKEN is a read-only search token)
    are removed, because gh would prefer them."""
    return {k: v for k, v in os.environ.items() if k not in SECRET_ENV_NAMES and k != "GH_TOKEN"}


def git(repo: Path, *args: str, check: bool = True) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        raise SyncError(f"git {' '.join(args)} failed in {repo}: {r.stderr.strip()[:300]}")
    return r.stdout


def never(path: str) -> bool:
    p = PurePosixPath(path)
    return (any(path.startswith(n) for n in NEVER) or p.name in (".env", "env") or
            (p.suffix == ".env") or p.name == "calls.jsonl" or p.name == "leak_guard.jsonl")


def allowed(path: str) -> bool:
    return not never(path) and (path in ALLOW_FILES or any(path.startswith(d) for d in ALLOW_DIRS))


def sheet_signature(path: Path) -> str:
    """The sheet's content (tabs, every cell value, merged regions), independent of save timestamps."""
    wb = openpyxl.load_workbook(path)
    h = hashlib.sha256()
    for ws in wb.worksheets:
        h.update(f"tab {ws.title}\n".encode())
        for row in ws.iter_rows(values_only=True):
            h.update(repr(row).encode())
        h.update(repr(sorted(str(m) for m in ws.merged_cells.ranges)).encode())
    return h.hexdigest()


def _files(repo: Path) -> list[str]:
    return [p for p in git(repo, "ls-files").splitlines() if p]


def prepare(local: Path, clone: Path, repo: str, full_sheet: Path, secrets: list[str],
            run_tests: Optional[list[str]] = None, fetch: bool = True) -> dict:
    """Copy into the clone, regenerate the sheet, check, stage, and record the staged tree."""
    if git(local, "status", "--porcelain"):
        raise SyncError("the local repository has uncommitted changes; commit them first so the shared copy "
                        "matches a local commit")
    if not (clone / ".git").exists():
        raise SyncError(f"{clone} is not a git clone of {repo}")
    origin = git(clone, "remote", "get-url", "origin").strip()
    if repo and repo not in origin:
        raise SyncError(f"the clone's origin is {origin}, not {repo}")
    if (clone / ".git" / PENDING).exists():
        restore(clone)  # an earlier step 1 that was not pushed: start again from the last commit
    if git(clone, "status", "--porcelain"):
        raise SyncError(f"the clone {clone} has changes this script did not make; look at them, then reset "
                        f"them (git -C {clone} reset --hard) first")
    if fetch:
        r = subprocess.run(["git", *GH_CREDENTIALS, "-C", str(clone), "pull", "--ff-only", "-q"],
                           capture_output=True, text=True, env=_remote_env())
        if r.returncode != 0:
            raise SyncError(f"could not update the clone from GitHub: {r.stderr.strip()[:300]}")
    local_commit = git(local, "rev-parse", "--short", "HEAD").strip()
    try:
        return _prepare(local, clone, full_sheet, secrets, run_tests, local_commit)
    except BaseException:
        restore(clone)  # a refused sync leaves the clone exactly at its last commit
        raise


def restore(clone: Path) -> None:
    """Put the clone back at its last commit (it is only a mirror; ignored files such as .venv stay)."""
    git(clone, "reset", "-q", "--hard", "HEAD")
    git(clone, "clean", "-fdq")
    (clone / ".git" / PENDING).unlink(missing_ok=True)


def _prepare(local: Path, clone: Path, full_sheet: Path, secrets: list[str], run_tests, local_commit: str) -> dict:
    want = sorted(p for p in _files(local) if allowed(p))
    have = [p for p in _files(clone) if allowed(p)]
    for p in sorted(set(have) - set(want)):  # removed locally
        (clone / p).unlink()
    for p in want:
        src, dst = local / p, clone / p
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not dst.exists() or dst.read_bytes() != src.read_bytes():
            shutil.copy2(src, dst)
    # the reference sheet: always the pipeline copy, regenerated; unchanged content keeps the old bytes
    sheet = clone / SHEET
    tmp = sheet.with_name(sheet.stem + ".new.xlsx")
    tmp.parent.mkdir(parents=True, exist_ok=True)
    make_pipeline_copy(full_sheet, tmp)
    if sheet.exists() and sheet_signature(sheet) == sheet_signature(tmp):
        tmp.unlink()
    else:
        tmp.replace(sheet)
    refs = load_reference(sheet)
    if not (is_pipeline_copy(refs) and sum(c.redacted for c in refs) == len(eval_ids(refs))) or load_forbidden_text(sheet):
        raise SyncError("the regenerated sheet is not a clean pipeline copy; nothing staged")
    # checks on everything that would be committed
    git(clone, "add", "-A")
    staged = _files(clone) + [p for p in git(clone, "diff", "--cached", "--name-only").splitlines() if p]
    bad = sorted({p for p in staged if never(p) and p != SHEET})
    if bad:
        raise SyncError(f"refusing: these must never be shared: {bad[:10]}")
    ev = {c.upper() for c in eval_ids(refs)}
    problems = []
    for p in sorted(set(staged)):
        f = clone / p
        if not f.is_file():
            continue
        data = f.read_bytes()
        if any(s.encode() in data for s in secrets):
            problems.append(f"{p} contains a secret value")
        if p.startswith("data/fewshot/"):
            found = {m.decode().upper() for m in re.findall(rb"CVE-\d{4}-\d{4,}", data, re.I)} & ev
            if found:
                problems.append(f"{p} names eval CVEs {sorted(found)[:3]}")
        if f.stat().st_size > 50_000_000:
            problems.append(f"{p} is larger than 50 MB")
        if p != SHEET and PurePosixPath(p).suffix.lower() in SPREADSHEETS:
            problems.append(f"{p} is a spreadsheet; the only one ever shared is the regenerated pipeline copy {SHEET}")
    if problems:
        raise SyncError("refusing: " + "; ".join(problems))
    test_result = None
    if run_tests:
        r = subprocess.run(run_tests, cwd=clone, capture_output=True, text=True,  # no keys, as a collaborator
                           env={**_remote_env(), "PYTHONPATH": "src"})
        test_result = (r.stdout.strip().splitlines() or ["(no output)"])[-1]
        if r.returncode != 0:
            raise SyncError(f"tests failed in the clone: {test_result}")
        if _unstaged(clone):
            raise SyncError("the tests left new files in the clone")
    status = git(clone, "status", "--short")
    stat = git(clone, "diff", "--cached", "--stat")
    diff = git(clone, "diff", "--cached")
    tree = git(clone, "write-tree").strip()
    pending = {"tree": tree, "local_commit": local_commit, "files": len(set(staged)), "status": status}
    (clone / ".git" / PENDING).write_text(json.dumps(pending, indent=1), encoding="utf-8")
    return {**pending, "stat": stat, "diff": diff, "tests": test_result, "changed": bool(status.strip())}


def push(clone: Path, message: str) -> str:
    """Commit and push exactly the staged tree that prepare() showed."""
    pf = clone / ".git" / PENDING
    if not pf.exists():
        raise SyncError("nothing prepared: run the prepare step first and review its file list and diff")
    pending = json.loads(pf.read_text(encoding="utf-8"))
    if git(clone, "write-tree").strip() != pending["tree"] or _unstaged(clone):
        raise SyncError("the clone changed after the file list was shown; run the prepare step again")
    if not git(clone, "diff", "--cached", "--name-only").strip():
        pf.unlink()
        return "nothing to commit: the shared copy already matches"
    git(clone, "commit", "-q", "-m", f"{message}\n\nSynced from local commit {pending['local_commit']}.")
    r = subprocess.run(["git", *GH_CREDENTIALS, "-C", str(clone), "push", "-q", "origin", "HEAD"],
                       capture_output=True, text=True, env=_remote_env())
    if r.returncode != 0:
        raise SyncError(f"push failed: {r.stderr.strip()[:300]}")
    pf.unlink()
    return git(clone, "log", "-1", "--format=%h %s").strip()


def _unstaged(clone: Path) -> bool:
    return bool(git(clone, "diff", "--name-only").strip() or
                git(clone, "ls-files", "--others", "--exclude-standard").strip())


def tests_command(local: Path) -> list[str]:
    py = local / ".venv" / "bin" / "python"
    return [str(py if py.exists() else sys.executable), "-m", "pytest", "-q", "-p", "no:cacheprovider"]
