"""Step 0 of the refresh: an existing snapshot is never written again, by any code path (no network)."""
import json

import pytest

from hscore import snapshot
from hscore.config import ROOT
from hscore.researcher import Researcher
from hscore.snapshot import SnapshotSealed


def _legacy(cache, sid="S-old"):
    """A finished snapshot made before sealing existed: its manifest has no status (like S20261111)."""
    s = cache / "snapshots" / sid
    (s / "evidence").mkdir(parents=True)
    (s / "manifest.json").write_text(json.dumps({"snapshot_id": sid, "created": "2099-01-01T00:00:00Z", "snapshot_date": "2099-01-01"}))
    from test_rules_runner import make_ev
    ev = make_ev()
    (s / "evidence" / f"{ev.cve}.json").write_text(json.dumps(ev.model_dump(mode="json")))
    return s, ev


def test_the_pinned_snapshot_refuses_every_write(cfg):
    pinned = ROOT / "cache" / "snapshots" / cfg.snapshot.pinned
    if not pinned.is_dir():
        pytest.skip("the pinned snapshot is not in cache/")
    before = snapshot.digest(ROOT / "cache", cfg.snapshot.pinned)
    assert snapshot.seal_reason(ROOT / "cache", cfg.snapshot.pinned, (cfg.snapshot.pinned, cfg.snapshot.sha256))
    with pytest.raises(SnapshotSealed, match="never writes into an existing snapshot"):
        Researcher(cfg, refresh=True)  # --refresh-evidence on S20261111
    res = Researcher(cfg)  # the default snapshot is the pinned one
    assert res.sealed and res.offline  # read-only: stored Evidence is used as it is, nothing is fetched or rebuilt
    for write in (lambda: res.cache.write_json({}, "evidence", "CVE-2099-0001.json"),
                  lambda: res.cache.write_bytes(b"x", "exploitdb.csv"),
                  lambda: res.cache.delete("github_search", "CVE-2099-0001.json"),  # what rerun_github_changes.py does
                  lambda: res.cache.write_json({"rejected": []}, "rejected.json")):  # run_researcher.py --check-rejected
        with pytest.raises(SnapshotSealed, match="is sealed"):
            write()
    assert snapshot.digest(ROOT / "cache", cfg.snapshot.pinned) == before == cfg.snapshot.sha256


def test_a_legacy_snapshot_is_read_only_and_served_as_stored(cfg, tmp_path):
    s, ev = _legacy(tmp_path)
    before = snapshot.digest(tmp_path, "S-old")
    res = Researcher(cfg, "S-old", cache_dir=tmp_path)
    assert "no status" in res.sealed and res.offline
    assert res.research(ev.cve) == ev  # returned as stored, never rebuilt or re-fetched
    with pytest.raises(SnapshotSealed):
        res.cache.write_json({}, "manifest.json")
    with pytest.raises(SnapshotSealed, match="never writes into an existing snapshot"):
        Researcher(cfg, "S-old", cache_dir=tmp_path, refresh=True)
    assert snapshot.digest(tmp_path, "S-old") == before


def test_a_new_snapshot_is_writable_until_sealed(cfg, tmp_path):
    res = Researcher(cfg, "S-new", cache_dir=tmp_path)
    assert res.sealed == "" and res.manifest()["status"] == snapshot.BUILDING
    res.cache.write_json({"x": 1}, "nvd", "CVE-2099-0001.json")
    again = Researcher(cfg, "S-new", cache_dir=tmp_path)  # an unfinished build can be resumed
    again.cache.write_json({"x": 2}, "nvd", "CVE-2099-0002.json")
    d = snapshot.seal(tmp_path, "S-new")
    assert d == snapshot.digest(tmp_path, "S-new") and snapshot.seal_reason(tmp_path, "S-new") == "it is sealed"
    with pytest.raises(SnapshotSealed):
        Researcher(cfg, "S-new", cache_dir=tmp_path).cache.write_json({}, "nvd", "CVE-2099-0003.json")
    with pytest.raises(SnapshotSealed, match="cannot be sealed again"):
        snapshot.seal(tmp_path, "S-new")


def test_a_snapshot_pinned_in_config_is_sealed_even_while_building(cfg, tmp_path):
    c = cfg.model_copy(deep=True)
    c.snapshot.pinned, c.snapshot.sha256 = "S-pin", "d" * 64
    Researcher(cfg, "S-pin", cache_dir=tmp_path).manifest()  # status building
    assert Researcher(c, "S-pin", cache_dir=tmp_path).sealed == "config.yaml pins it with its digest"


def test_import_never_replaces_an_existing_snapshot(tmp_path):
    from test_collab import _fake_snapshot
    src = tmp_path / "src"
    _fake_snapshot(src)
    arc = tmp_path / "snap.tar.gz"
    snapshot.export(src, "S-x", arc)
    dst = tmp_path / "dst"
    snapshot.import_archive(arc, dst)
    files = {p: p.read_bytes() for p in sorted((dst / "snapshots" / "S-x").rglob("*")) if p.is_file()}
    assert snapshot.import_archive(arc, dst)["already_present"] is True  # the same snapshot again: nothing written
    assert {p: p.read_bytes() for p in sorted((dst / "snapshots" / "S-x").rglob("*")) if p.is_file()} == files
    other = tmp_path / "other"
    _fake_snapshot(other)
    (other / "snapshots" / "S-x" / "evidence" / "CVE-2099-0009.json").write_text("{}")
    with pytest.raises(SnapshotSealed, match="never replaced"):
        snapshot.import_archive(arc, other)


def test_extracted_text_is_write_once(cfg, tmp_path):
    res = Researcher(cfg, "S-t", cache_dir=tmp_path)
    assert res.cache.put_text("ab" * 32, "first") == "first"
    assert res.cache.put_text("ab" * 32, "second") == "first"  # an earlier snapshot points to the first text
    assert res.cache.get_text("ab" * 32) == "first"
