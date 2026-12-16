"""Results store: current state per (CVE, model) plus an append-only history."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

from .config import ROOT, scrub
from .schema import Record

_lock = threading.Lock()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Store:
    def __init__(self, state_dir: str | Path | None = None):
        self.dir = Path(state_dir) if state_dir else ROOT / "state"
        self.results = self.dir / "results"
        self.history = self.dir / "history.jsonl"

    def _path(self, model: str, cve: str) -> Path:
        return self.results / model / f"{cve}.json"

    def load(self, model: str, cve: str) -> Optional[Record]:
        p = self._path(model, cve)
        return Record.model_validate_json(p.read_text(encoding="utf-8")) if p.exists() else None

    def save(self, record: Record, event: str, note: str = "") -> None:
        """Write the current state and append the change to history.jsonl."""
        if not record.model:
            raise ValueError("record.model is required to store a result")
        body = scrub(record.model_dump_json(indent=2))
        entry = scrub(json.dumps(
            {"time": utc_now(), "event": event, "note": note, "cve": record.cve,
             "model": record.model, "record": json.loads(body)}, ensure_ascii=False))
        with _lock:
            p = self._path(record.model, record.cve)
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(".json.tmp")
            tmp.write_text(body, encoding="utf-8")
            tmp.replace(p)
            with self.history.open("a", encoding="utf-8") as f:
                f.write(entry + "\n")

    def models(self) -> list[str]:
        return sorted(p.name for p in self.results.iterdir() if p.is_dir()) if self.results.exists() else []

    def iter_records(self, model: Optional[str] = None) -> Iterator[Record]:
        for m in ([model] if model else self.models()):
            d = self.results / m
            if d.exists():
                for p in sorted(d.glob("CVE-*.json")):
                    yield Record.model_validate_json(p.read_text(encoding="utf-8"))
