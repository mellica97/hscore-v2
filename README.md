# H-SCORE v2

H-SCORE is a five-dimension prioritization score for hardware and firmware CVEs, reported alongside
the CVSS base score. Models choose the letters (PAD, ES, HL, AS, MS) from fetched evidence under the
frozen rubric `data/rubric/H-SCORE_rubric_v2.md`; code computes every score, label status and vector.

This README covers setting up a machine, scoring the corpus with a local open-weight model (Qwen or
Llama) on the shared evidence snapshot, and sending the results back.

## Quickstart

Requirements: Python 3.12 (`.python-version`), git, about 5 GB of disk for the snapshot and the
browser, and for local models a GPU server (see [Local models](#local-models)).

```bash
git clone <repository-url> hscore && cd hscore
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements-lock.txt      # exact versions of every package
pip install -e .                          # the hscore package itself
python -m playwright install chromium     # headless browser used when building evidence
cp .env.example .env                      # then fill in only what you need (see below)
python scripts/doctor.py                  # checks everything and prints what to fix
python -m pytest                          # the test suite: no network, no model calls
```

`.env` holds the names below. Values are never printed, logged or committed.

| Variable | Needed for |
|---|---|
| `LLM_API_KEY`, `LLM_BASE_URL` | the CyVerse gateway models (`gpt-luna`, `claude-haiku`) |
| `LOCAL_LLM_BASE_URL` | a local model, e.g. `http://localhost:8000/v1` (vLLM) or `http://localhost:11434/v1` (Ollama) |
| `NVD_API_KEY`, `GITHUB_TOKEN` | building evidence only; collaborators scoring a shared snapshot do not need them |

## Collaborator workflow (local model, shared evidence)

Every model must score exactly the same evidence, so collaborators do not fetch the web. You receive a
snapshot archive (`snapshot_<id>.tar.gz` and `snapshot_<id>.tar.gz.sha256`) separately from the
repository.

```bash
python scripts/import_snapshot.py snapshot_S20261111.tar.gz     # verifies the checksum, every file and the digest
# start your model server (next section), set LOCAL_LLM_BASE_URL in .env, and in config.yaml set
# models.<key>.gpu (and quantization / context_length if yours differ)
python scripts/doctor.py --models qwen2.5-32b                   # endpoint, model list, context window, hashes
python scripts/run_corpus.py --models qwen2.5-32b --pilot 5 --seed 1 --state-dir state/smoke   # 5-CVE smoke run
python scripts/run_corpus.py --models qwen2.5-32b --pilot 50 --seed 20261112                   # the pilot
python scripts/run_corpus.py --models qwen2.5-32b                                              # the full run
python scripts/run_corpus.py --models qwen2.5-32b --resume                                     # continue after an interruption
python scripts/package_run.py output/<run_id>                   # -> exports/run_<run_id>.zip: send this back
```

The snapshot has **two fingerprints, and they are meant to differ**:

| Fingerprint | Where | What it checks | Checked by |
|---|---|---|---|
| Archive checksum<br>S20261111: `3c993d679511cc23cc9b78e53f15299a828987d58317fa939a475cfac5c91190` | `snapshot_<id>.tar.gz.sha256`, next to the archive | the download: the `.tar.gz` file arrived complete and unchanged | `import_snapshot.py`, before it extracts anything (or `shasum -a 256 -c snapshot_<id>.tar.gz.sha256`) |
| Snapshot digest<br>S20261111: `4dbb8233c7023770d06b28f7c543672c279f8e1ecee369950eb62b122bfb7500` | `snapshot.sha256` in `config.yaml` | the snapshot contents: a SHA-256 over every file's path and SHA-256 in `cache/snapshots/<id>/`; the page records there carry the SHA-256 of each page's bytes and text, so those are covered too | `import_snapshot.py` after extracting, `doctor.py`, and every run, which refuses to start on a mismatch |

The checksum covers the compressed archive and the digest covers the extracted files, so the two are
never equal. A matching checksum means the download is good. A matching digest means you score
exactly the evidence everyone else scores.

Rules that keep runs comparable:

- Once a snapshot is imported, runs are **offline**: they score only that snapshot and fail if any CVE's
  evidence is missing. Do not pass `--online`.
- A run **refuses to start** if the rubric, the few-shot file or the snapshot differs from the hashes
  pinned in `config.yaml`. Do not pass `--allow-different-inputs`; pull the repository again instead.
- Do not edit anything under `data/`, and do not change prompts or `config.yaml` beyond your model entry.
- Local models run at temperature 0, need no key and cost nothing. Each run writes its own
  `output/<run_id>/` with `manifest.json` (model name, quantization, server and version, GPU, context
  length, temperature, the three input hashes) and `results.jsonl`.

## Local models

Any OpenAI-compatible server works. The prompts need a context of **at least 32,768 tokens** (the
largest, the critic's, is about 22,000 tokens plus 4,000 for the answer). At startup the run reads the
server's model list and context window, measures the largest prompt it will send, and stops with a
clear message if it does not fit; it never lets a server truncate a prompt.

`config.yaml` has four ready entries (`endpoint: local`, URL from `LOCAL_LLM_BASE_URL`). The `name` must
be exactly what the server lists at `/v1/models`. Run one model server at a time.

| key | name | server |
|---|---|---|
| `qwen2.5-32b` | `Qwen/Qwen2.5-32B-Instruct` | vLLM |
| `llama-3.3-70b` | `meta-llama/Llama-3.3-70B-Instruct` | vLLM |
| `qwen2.5-32b-ollama` | `qwen2.5:32b-instruct` | Ollama |
| `llama-3.3-70b-ollama` | `llama3.3:70b` | Ollama |

### vLLM (recommended)

```bash
pip install vllm          # in a separate environment on the GPU machine
# Qwen2.5-32B-Instruct: about 65 GB of weights in bf16 (one 80 GB GPU, or two GPUs with --tensor-parallel-size 2)
vllm serve Qwen/Qwen2.5-32B-Instruct --max-model-len 32768 --port 8000
# Llama 3.3 70B Instruct: about 140 GB in bf16 (e.g. two 80 GB GPUs); accept the licence on Hugging Face, set HF_TOKEN
vllm serve meta-llama/Llama-3.3-70B-Instruct --max-model-len 32768 --tensor-parallel-size 2 --port 8000
```

Then `LOCAL_LLM_BASE_URL=http://<host>:8000/v1`. vLLM reports its context (`max_model_len`) and
version, and its tokenizer is used to measure prompts. For a smaller GPU, serve a quantized checkpoint
(for example `Qwen/Qwen2.5-32B-Instruct-AWQ`) and set the entry's `name` and `quantization` to match.

### Ollama (alternative)

```bash
OLLAMA_CONTEXT_LENGTH=32768 ollama serve      # port 11434; the default context is far too small
ollama pull qwen2.5:32b-instruct              # or: ollama pull llama3.3:70b
```

Then `LOCAL_LLM_BASE_URL=http://<host>:11434/v1`. If your Ollama version ignores
`OLLAMA_CONTEXT_LENGTH`, create a model with `PARAMETER num_ctx 32768` in a Modelfile. Ollama does not
always report the context it uses, so keep `context_length: 32768` in the entry in step with the server.
Ollama's default tags are 4-bit (`Q4_K_M`); record another quantization in the entry if you use one.

A smaller Llama for testing: `meta-llama/Llama-3.1-8B-Instruct` (vLLM) or `llama3.1:8b` (Ollama); change
the entry's `name`.

## Commands

| Command | What it does |
|---|---|
| `scripts/doctor.py` | checks Python, packages, Playwright, `.env`, `.gitignore`, input hashes, snapshot, endpoints, context |
| `scripts/run_corpus.py` | scores the corpus (`--pilot N --seed S`, `--resume`, `--models`, `--evidence-only`, `--offline`) |
| `scripts/run_tuning.py` | the tuning-set smoke test with a match table against the reference sheet |
| `scripts/review_queue.py export / import` | the human review queue (spreadsheet out, decisions in) |
| `scripts/recompute_scores.py` | re-applies weights and level values from `config.yaml` to stored letters, no model calls |
| `scripts/recompute_checks.py` | re-runs checks C1-C10 on stored results, no model calls |
| `scripts/package_run.py` | packs a run's shareable files |
| `scripts/merge_runs.py` | combines runs into one comparison table (Phase 7 input) |
| `scripts/export_snapshot.py`, `import_snapshot.py` | share an evidence snapshot as one archive with a checksum |
| `scripts/pin_inputs.py` | pins the rubric, few-shot and snapshot hashes in `config.yaml` |
| `scripts/build_fewshot.py` | rebuilds `data/fewshot/examples_v2.json` from the reference sheet |
| `scripts/refresh.py` | the dynamic refresh (spec section 9): KEV, NVD and GitHub again, only ES and MS re-scored (`--dry-run`) |

## Refresh and sealed snapshots

A snapshot is written only while it is being built. Every finished snapshot (imported, pinned in `config.yaml`,
sealed, or made before sealing existed, such as S20261111) is read-only for every code path; `--refresh-evidence`
works only into a new snapshot ID. `scripts/refresh.py` re-checks the sources that change after scoring:

- **KEV**: a newly listed corpus CVE moves to ES Active, reason `KEV listed <date>` (code, no model call).
- **NVD**: records modified since the last refresh (`lastModStartDate`/`lastModEndDate`, 120-day windows, paged,
  rate-limited). Each changed CVE gets the Researcher again, the Reference reader, the ES and MS scorers with the
  stored HL `root_unpatchable`, checks C1-C10 and the score. Newly rejected CVEs become `rejected`.
- **GitHub** (every `refresh.github_every_days` days): new repositories for CVEs below ES Weaponized; the Reference
  reader classifies each one before it can change ES.

PAD, HL and AS are never re-scored, reviewer overrides are never overwritten (an overridden cell with new evidence
goes back to the review queue as `evidence-changed`), and every change is appended to `<state>/refresh_log.jsonl`.
Each refresh writes a new sealed snapshot (`S<date>`, `S<date>-2`, ...); the paper keeps reporting `snapshot.pinned`.
Only the models under `refresh.models` are refreshed, and a refresh stops before any model call whose estimated cost
exceeds `refresh.max_cost_usd`. Scheduling (not installed for you), e.g. cron every day at 03:15:

```bash
15 3 * * * cd "/path/to/H-score version 4" && .venv/bin/python scripts/refresh.py >> output/refresh_cron.log 2>&1
```

On Windows: `schtasks /Create /SC DAILY /ST 03:15 /TN hscore-refresh /TR "cmd /c cd /d C:\path\to\repo && .venv\Scripts\python.exe scripts\refresh.py >> output\refresh_cron.log 2>&1"`.

## For the maintainer: sharing a snapshot

After the evidence run (the Phase 6 run builds it):

```bash
python scripts/pin_inputs.py --snapshot          # pins the snapshot digest (and the rubric / few-shot hashes)
git commit -am "Pin snapshot S20261111"          # collaborators pull this config.yaml
python scripts/export_snapshot.py                # -> exports/snapshot_S20261111.tar.gz and .sha256
```

Send the archive and its `.sha256` file outside git. The `.sha256` file holds the archive checksum,
which is not the digest pinned in `config.yaml` (see [the two fingerprints](#collaborator-workflow-local-model-shared-evidence)).
To combine results:
`python scripts/merge_runs.py output/<luna_run> output/<qwen_run> output/<llama_run>`.

### Syncing the shared repository

The shared repository (`sharing.repo` in `config.yaml`) is a separate clone at `sharing.clone`
(`../hscore-v2-shared`; create it once with `gh repo clone mellica97/hscore-v2 ../hscore-v2-shared`).
Commit locally first, then:

```bash
python scripts/sync_shared.py                      # step 1: copy, check, test; shows the file list and diff
python scripts/sync_shared.py --push -m "message"  # step 2, after reviewing: commits and pushes exactly that
```

Step 1 copies only git-tracked files of a clean local repository from an allowlist: `src/`, `scripts/`,
`tests/`, `config.yaml`, `README.md`, the dependency files, `.gitignore`, `.env.example`,
and `data/rubric/`, `data/fewshot/`, `data/mitre/` and `data/corpus/`.
It removes files deleted locally. It always regenerates the reference sheet as the pipeline copy and
never copies the full sheet, `cache/`, `state/`, `output/`, `review/`, `exports/` or `.env`. It refuses
if a file holds a key value or a few-shot file names an eval CVE, and it runs the tests in the clone
without the keys in the environment. It stages the change, prints the file list and diff stat, and
writes the full diff to `exports/sync_diff_<time>.patch`. Nothing is committed or pushed in step 1.
Step 2 refuses if anything in the clone changed after step 1. A refused step 1 leaves the clone at
its last commit.

## What is shared

| Where | Contents |
|---|---|
| **The git repository** | `src/`, `scripts/`, `tests/`, `config.yaml`, `requirements.txt`, `requirements-lock.txt`, `pyproject.toml`, `.python-version`, `.env.example`, `.gitignore`, `README.md`, and `data/`: the rubric, the **pipeline copy** of the reference sheet (the 21 tuning rows complete; the 85 eval rows with their CVE ID, Set and input columns only, no labels and no advisory excerpts; no history, Note, Rubric-defect or Rubric ambiguous columns; no v0.4 tab), the corpus list, the CWE / CAPEC files with `SOURCES.json`, and `data/fewshot/` (`examples_v2.json`, `quote_fixes.csv`, `reason_quote_check.csv`) |
| **The snapshot archive** (not in git) | `cache/snapshots/<id>/`: snapshot manifest, `kev.json`, `exploitdb.csv`, `rejected.json`, `nvd/`, `cverecord/`, `github_search/`, `pages/` (fetch metadata), `evidence/` (one Evidence object per CVE); and the page bytes and extracted texts those pages point to (`cache/blobs/`, `cache/text/`); plus `SNAPSHOT_MANIFEST.json` with every file's SHA-256 and the snapshot digest |
| **A packaged run** (not in git) | `manifest.json`, `results.jsonl`, `available_models.json`, `local_model.json`, `*_report.md` |
| **Never shared** (git-ignored) | `.env` and any key; `output/*/calls.jsonl` (raw model responses) and `leak_guard.jsonl`; `review/` (queue files) and `state/` (results store, overrides, history, validation flags); `cache/` outside an exported snapshot; `exports/` |
