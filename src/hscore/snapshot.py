"""Evidence snapshots: digest, export to one archive, import with verification, offline use.

A snapshot is everything under cache/snapshots/<id>/ (NVD and CVE records, KEV and Exploit-DB
copies, GitHub searches, page records, Evidence objects) plus the raw page bytes and extracted
texts its page records point to (cache/blobs/, cache/text/).

The snapshot DIGEST is the SHA-256 over the sorted list of (path, SHA-256 of the file) for the
files under cache/snapshots/<id>/, excluding the local import marker. The page records carry the
SHA-256 of the raw bytes and of the extracted text, so the digest also pins every page.
The archive CHECKSUM is the SHA-256 of the archive file itself.

SEALING. A snapshot is written only while it is being built (its manifest says status "building",
which the Researcher sets when it creates a new snapshot folder). Every other existing snapshot is
sealed and read-only, for every code path: one that was imported, one that config.yaml pins with its
digest, one whose manifest says "sealed" (seal() sets it when a build or a refresh is finished), and
one made before sealing existed (no status in its manifest, such as S20261111). A sealed snapshot is
never written, rebuilt, re-fetched or replaced; new evidence always goes into a new snapshot ID.
"""
from __future__ import annotations

import hashlib
import io
import json
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

MARKER = "imported.json"  # written by import, never part of the digest or an export
ARCHIVE_MANIFEST = "SNAPSHOT_MANIFEST.json"
BUILDING, SEALED = "building", "sealed"


class SnapshotError(Exception):
    pass


class SnapshotSealed(SnapshotError):
    """A write into a sealed (finished) snapshot was refused."""


def seal_reason(cache_dir: Path, snapshot_id: str, pinned: Optional[tuple[str, str]] = None) -> str:
    """'' if the snapshot may be written (it does not exist yet, or it is being built); otherwise why it is
    sealed. `pinned` is (config snapshot.pinned, config snapshot.sha256)."""
    root = Path(cache_dir) / "snapshots" / snapshot_id
    if not root.exists():
        return ""
    if (root / MARKER).exists():
        return "it was imported from an archive"
    if pinned and pinned[0] == snapshot_id and pinned[1]:
        return "config.yaml pins it with its digest"
    man = root / "manifest.json"
    if not man.exists():
        return "" if not any(root.iterdir()) else "it has files but no manifest.json"
    try:
        status = json.loads(man.read_text(encoding="utf-8")).get("status")
    except ValueError:
        return "its manifest.json is unreadable"
    if status == BUILDING:
        return ""
    if status == SEALED:
        return "it is sealed"
    return "it was made before snapshots were sealed (its manifest has no status), so it is final"


def seal(cache_dir: Path, snapshot_id: str) -> str:
    """Mark a snapshot that is being built as finished, and return its digest. Nothing writes into it afterwards."""
    root = Path(cache_dir) / "snapshots" / snapshot_id
    p = root / "manifest.json"
    man = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    if man.get("status") != BUILDING:
        raise SnapshotSealed(f"snapshot {snapshot_id} is not being built (status {man.get('status')!r}); it cannot be sealed again")
    man["status"], man["sealed"] = SEALED, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(man, indent=1, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    tmp.replace(p)
    return digest(cache_dir, snapshot_id)


def _sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot_files(cache_dir: Path, snapshot_id: str) -> list[Path]:
    root = cache_dir / "snapshots" / snapshot_id
    if not root.is_dir():
        raise SnapshotError(f"snapshot {snapshot_id!r} not found under {root}")
    return sorted(p for p in root.rglob("*") if p.is_file() and p.name != MARKER and not p.name.endswith(".tmp"))


def digest(cache_dir: Path, snapshot_id: str) -> str:
    """The snapshot digest (see the module docstring)."""
    h = hashlib.sha256()
    root = cache_dir / "snapshots" / snapshot_id
    for p in snapshot_files(cache_dir, snapshot_id):
        h.update(f"{p.relative_to(root).as_posix()}\0{_sha_file(p)}\n".encode())
    return h.hexdigest()


def referenced_blobs(cache_dir: Path, snapshot_id: str) -> list[Path]:
    """Raw page bytes and extracted texts the snapshot's page records and Evidence objects point to (a refreshed
    snapshot carries Evidence objects copied from its parent, whose pages may have been fetched again since)."""
    shas = set()
    root = cache_dir / "snapshots" / snapshot_id
    for rec in (root / "pages").glob("*.json"):
        shas.add(json.loads(rec.read_text(encoding="utf-8")).get("sha256") or "")
    for rec in (root / "evidence").glob("*.json"):
        for ref in json.loads(rec.read_text(encoding="utf-8")).get("references") or []:
            shas.add((ref.get("page") or {}).get("sha256") or "")
    out = set()
    for sha in shas - {""}:
        for p in (cache_dir / "blobs" / sha[:2] / sha, cache_dir / "text" / sha[:2] / f"{sha}.txt"):
            if p.exists():
                out.add(p)
    return sorted(out)


def evidence_status(cache_dir: Path, snapshot_id: str, cves: list[str]) -> list[str]:
    """CVEs with no Evidence object in the snapshot."""
    ev = cache_dir / "snapshots" / snapshot_id / "evidence"
    return [c for c in cves if not (ev / f"{c}.json").exists()]


def export(cache_dir: Path, snapshot_id: str, out: Path, extra_meta: Optional[dict] = None) -> dict:
    """Write the snapshot to one .tar.gz plus a .sha256 file next to it. Returns the archive manifest."""
    files = snapshot_files(cache_dir, snapshot_id) + referenced_blobs(cache_dir, snapshot_id)
    listing = [{"path": p.relative_to(cache_dir).as_posix(), "sha256": _sha_file(p), "bytes": p.stat().st_size}
               for p in files]
    man = {"snapshot_id": snapshot_id, "digest": digest(cache_dir, snapshot_id),
           "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "files": len(listing), "bytes": sum(x["bytes"] for x in listing),
           "evidence_objects": len(list((cache_dir / "snapshots" / snapshot_id / "evidence").glob("*.json"))),
           **(extra_meta or {}), "listing": listing}
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    with tarfile.open(tmp, "w:gz") as tar:
        body = json.dumps(man, indent=1).encode()
        info = tarfile.TarInfo(ARCHIVE_MANIFEST)
        info.size, info.mtime = len(body), 0
        tar.addfile(info, io.BytesIO(body))
        for x in listing:
            tar.add(cache_dir / x["path"], arcname=f"cache/{x['path']}", recursive=False)
    tmp.replace(out)
    checksum = _sha_file(out)
    Path(str(out) + ".sha256").write_text(f"{checksum}  {out.name}\n", encoding="utf-8")
    man["archive_sha256"] = checksum
    return man


def read_checksum_file(archive: Path) -> Optional[str]:
    p = Path(str(archive) + ".sha256")
    return p.read_text(encoding="utf-8").split()[0] if p.exists() else None


def import_archive(archive: Path, cache_dir: Path, expected_sha256: Optional[str] = None) -> dict:
    """Verify the archive checksum, extract it into cache_dir, verify every file and the digest, and mark
    the snapshot as imported. A snapshot already in cache_dir is never written: the same snapshot again is a
    no-op, and a different one with the same ID is refused (an existing snapshot is never replaced)."""
    expected = expected_sha256 or read_checksum_file(archive)
    if not expected:
        raise SnapshotError(f"no checksum: pass --sha256 or put {archive.name}.sha256 next to the archive")
    actual = _sha_file(archive)
    if actual != expected:
        raise SnapshotError(f"archive checksum mismatch: expected {expected}, got {actual}; do not use this file")
    with tarfile.open(archive, "r:gz") as tar:
        try:
            man = json.loads(tar.extractfile(ARCHIVE_MANIFEST).read())
        except KeyError as e:
            raise SnapshotError(f"{archive.name} has no {ARCHIVE_MANIFEST}") from e
        sid = man["snapshot_id"]
        target = cache_dir / "snapshots" / sid
        if target.exists():
            have = digest(cache_dir, sid)
            if have != man["digest"]:
                raise SnapshotSealed(f"a different snapshot {sid} is already in {cache_dir} (digest {have[:12]}...); "
                                     "an existing snapshot is never replaced. Import into another cache folder, or "
                                     "remove that snapshot folder yourself if you are sure it is not needed.")
            return {**{k: v for k, v in man.items() if k != "listing"}, "archive_sha256": actual,
                    "already_present": True}
        members = [m for m in tar.getmembers() if m.name != ARCHIVE_MANIFEST]
        for m in members:
            if not m.name.startswith("cache/") or not m.isfile():
                raise SnapshotError(f"unexpected entry in the archive: {m.name!r}")
            m.name = m.name[len("cache/"):]
        tar.extractall(cache_dir, members=members, filter="data")
    bad = [x["path"] for x in man["listing"] if _sha_file(cache_dir / x["path"]) != x["sha256"]]
    if bad:
        raise SnapshotError(f"{len(bad)} file(s) differ from the archive manifest after extraction, e.g. {bad[:3]}")
    got = digest(cache_dir, sid)
    if got != man["digest"]:
        raise SnapshotError(f"snapshot digest after import is {got}, the archive says {man['digest']}")
    marker = {"archive": archive.name, "archive_sha256": actual, "digest": got,
              "imported": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "files": man["files"]}
    (target / MARKER).write_text(json.dumps(marker, indent=1), encoding="utf-8")
    return {**{k: v for k, v in man.items() if k != "listing"}, "archive_sha256": actual}


def is_imported(cache_dir: Path, snapshot_id: str) -> bool:
    return (cache_dir / "snapshots" / snapshot_id / MARKER).exists()
