"""Configuration (config.yaml) and secrets (.env).

Secrets are read from the environment only. They are never stored on the config
object, printed or logged; `secret_values()` exists so writers can scrub them.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal, Optional

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .schema import DIMS, LETTERS

ROOT = Path(__file__).resolve().parents[2]
SECRET_ENV_NAMES = ("LLM_API_KEY", "NVD_API_KEY", "GITHUB_TOKEN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY")


class ConfigError(Exception):
    pass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RubricCfg(_Strict):
    path: str
    version: str


class InputsCfg(_Strict):
    reference_sheet: str
    corpus: str
    corpus_count: int
    tuning_count: int
    eval_count: int


class EndpointCfg(_Strict):
    base_url_env: str
    api_key_env: Optional[str] = None


class ModelCfg(_Strict):
    name: str
    endpoint: str
    cache_control: bool = False  # mark the fixed prompt prefix for caching
    # What a local server cannot always report; recorded in the run manifest.
    server: str = ""  # vllm | ollama
    context_length: Optional[int] = None  # tokens; for Ollama, the num_ctx / OLLAMA_CONTEXT_LENGTH the server uses
    quantization: str = ""
    gpu: str = ""


class LLMCfg(_Strict):
    temperature: float = 0
    max_tokens: int = 4000
    json_mode: bool = True
    concurrency: int = Field(2, ge=1)
    requests_per_minute: float = Field(30, gt=0)
    max_tries: int = Field(5, ge=1, le=5)
    backoff_base_s: float = 2.0
    timeout_s: float = 180


class SnapshotCfg(_Strict):
    pinned: str
    sha256: str = ""  # digest of the pinned snapshot (hscore.snapshot.digest); required for offline runs


class PinnedInputsCfg(_Strict):
    rubric_sha256: str = ""
    fewshot_sha256: str = ""


class ResearcherCfg(_Strict):
    user_agent: str
    archive_user_agent: str = "hscore-research/2.0 (academic vulnerability-evidence study)"
    timeout_s: float = 30
    max_bytes: int = 20_000_000
    max_text_chars: int = 400_000
    fetch_workers: int = 6
    per_host_delay_s: float = 1.0
    use_web_archive: bool = True
    github_repos_per_cve: int = 5
    github_readme_max_cves: int = 3
    github_large_repo_files: int = 1000
    excerpt_chars_per_reference: int = 12_000
    render_empty: bool = True  # load an "empty" page once in headless Chromium before the archive fallback
    render_timeout_s: float = 30


class MitreFile(_Strict):
    version: str
    url: str
    file: str


class MitreCfg(_Strict):
    cwe: MitreFile
    capec: MitreFile


class CriticCfg(_Strict):
    mode: Literal["rescore", "advisory"] = "rescore"
    per_model: dict[str, Literal["rescore", "advisory"]] = Field(default_factory=dict)
    adopt_requires_confidence: bool = True  # an unconfident "adopt" keeps the label and sends it to review

    def mode_for(self, model_key: str) -> str:
        return self.per_model.get(model_key, self.mode)


class ValidationCfg(_Strict):
    named_sources: dict[str, str] = Field(default_factory=dict)  # venue / author name -> its web domain


class SharingCfg(_Strict):
    repo: str = ""  # owner/name of the shared GitHub repository
    clone: str = "../hscore-v2-shared"  # the local clone of it, relative to this repository


class ReviewCfg(_Strict):
    rule1_confirm: bool = True  # send a case to review when MS rule 1 changed the MS letter


class RefreshCfg(_Strict):
    """Dynamic refresh (spec section 9, scripts/refresh.py)."""
    models: list[str] = Field(default_factory=list)  # models a refresh re-scores; empty = the primary model only
    github_every_days: float = Field(7, gt=0)  # how often the GitHub proof-of-concept re-check runs
    nvd_max_window_days: int = Field(120, ge=1, le=120)  # NVD allows at most 120 days per lastMod query
    max_cost_usd: float = Field(2.0, ge=0)  # a refresh stops before (and during) model calls that would cost more


class Price(_Strict):
    input: float = Field(ge=0)
    output: float = Field(ge=0)
    cached_input: Optional[float] = Field(None, ge=0)  # price of input tokens read from the prompt cache
    cache_write: Optional[float] = Field(None, ge=0)   # price of input tokens written to the prompt cache


class PromptCfg(_Strict):
    fewshot_list: str = "core"
    fewshot_required: dict[str, list[str]] = Field(default_factory=dict)
    target_excerpt_chars: int = 12_000   # excerpt budget for the target CVE in scorer prompts
    reader_excerpt_chars: int = 12_000   # per reference, for the Reference reader
    cve_workers: int = 2


class Config(_Strict):
    rubric: RubricCfg
    inputs: InputsCfg
    weights: dict[str, float]
    levels: dict[str, dict[str, float]]
    endpoints: dict[str, EndpointCfg]
    models: dict[str, ModelCfg]
    runs: list[str]
    primary_model: str
    agent_models: dict[str, str] = Field(default_factory=dict)
    llm: LLMCfg = Field(default_factory=LLMCfg)
    prices_usd_per_million_tokens: dict[str, Price] = Field(default_factory=dict)
    snapshot: SnapshotCfg
    pinned_inputs: PinnedInputsCfg = Field(default_factory=PinnedInputsCfg)
    prompt: PromptCfg = Field(default_factory=PromptCfg)
    review: ReviewCfg = Field(default_factory=ReviewCfg)
    sharing: SharingCfg = Field(default_factory=SharingCfg)
    critic: CriticCfg = Field(default_factory=CriticCfg)
    refresh: RefreshCfg = Field(default_factory=RefreshCfg)
    pad_location_terms: list[str] = Field(default_factory=list)
    validation: ValidationCfg = Field(default_factory=ValidationCfg)
    third_party_cnas: list[str] = Field(default_factory=list)
    researcher: ResearcherCfg
    mitre: MitreCfg

    @model_validator(mode="after")
    def _check(self):
        if set(self.weights) != set(DIMS):
            raise ValueError(f"weights must have exactly the keys {DIMS}")
        if any(w < 0 for w in self.weights.values()):
            raise ValueError("weights must be non-negative")
        if abs(sum(self.weights.values()) - 1.0) > 1e-9:
            raise ValueError(f"weights must sum to 1.0 (got {sum(self.weights.values())})")
        if set(self.levels) != set(DIMS):
            raise ValueError(f"levels must have exactly the keys {DIMS}")
        for dim in DIMS:
            if set(self.levels[dim]) != set(LETTERS[dim]):
                raise ValueError(f"levels.{dim} must have exactly the letters {LETTERS[dim]}")
            if any(not 0 <= v <= 1 for v in self.levels[dim].values()):
                raise ValueError(f"levels.{dim} values must be within 0..1")
        for key, m in self.models.items():
            if m.endpoint not in self.endpoints:
                raise ValueError(f"model {key}: unknown endpoint {m.endpoint!r}")
        for key in [*self.runs, self.primary_model, *self.agent_models.values(), *self.refresh.models]:
            if key not in self.models:
                raise ValueError(f"model key {key!r} is not defined under models")
        return self

    def path(self, relative: str) -> Path:
        p = Path(relative)
        return p if p.is_absolute() else ROOT / p


def load_env() -> None:
    """Load .env once. Existing environment variables win."""
    load_dotenv(ROOT / ".env", override=False)


def load_config(path: str | Path | None = None) -> Config:
    load_env()
    p = Path(path) if path else ROOT / "config.yaml"
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise ConfigError(f"config file not found: {p}") from e
    try:
        return Config.model_validate(raw)
    except Exception as e:  # pydantic.ValidationError
        raise ConfigError(f"invalid config {p}: {e}") from e


def secret_values() -> list[str]:
    """Current secret values, longest first, for scrubbing anything written to disk."""
    vals = {os.environ.get(n, "") for n in SECRET_ENV_NAMES}
    return sorted((v for v in vals if len(v) >= 6), key=len, reverse=True)


def scrub(text: str) -> str:
    for v in secret_values():
        if v in text:
            text = text.replace(v, "[REDACTED]")
    return text
