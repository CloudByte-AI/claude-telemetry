import os
import time
from concurrent.futures import ThreadPoolExecutor

from src.provguard.state import StateStore


def test_parallel_writers_keep_every_source(tmp_path):
    store = StateStore(tmp_path)
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda i: store.taint("session", {"channel": f"mcp:{i}"}), range(8)))
    data = store.get("session")
    assert data["tainted"] and len(data["sources"]) == 8
    assert len(list((tmp_path / "sessions").glob("*.json"))) == 1
    assert len(next((tmp_path / "sessions").glob("*.json")).stem) == 64


def test_stale_lock_and_retention(tmp_path):
    store = StateStore(tmp_path)
    path = store.path("s")
    lock = path.with_suffix(".lock")
    lock.touch()
    os.utime(lock, (time.time() - 31,) * 2)
    store.taint("s", {"channel": "web"})
    os.utime(path, (time.time() - 8 * 86400,) * 2)
    assert store.sweep() == 1
    assert not store.get("s")["tainted"]


def test_clear_retains_history_and_sources_are_capped(tmp_path):
    store = StateStore(tmp_path)
    for i in range(25):
        store.taint("s", {"channel": str(i)})
    assert len(store.get("s")["sources"]) == 20
    assert store.get("s")["sources"][0]["channel"] == "0"
    clean = store.clear("s")
    assert not clean["tainted"] and clean["cleared_at"] and clean["sources"] == []


def test_corrupt_state_is_not_treated_as_clean(tmp_path):
    import pytest
    store = StateStore(tmp_path)
    store.path("s").write_text("{", encoding="utf-8")
    with pytest.raises(ValueError):
        store.get("s")


def test_windows_pending_delete_lock_is_retried(tmp_path, monkeypatch):
    original = os.open
    attempts = []
    def opening(path, flags, *args, **kwargs):
        if str(path).endswith(".lock") and not attempts:
            attempts.append(True)
            raise PermissionError("Windows delete-pending lock")
        return original(path, flags, *args, **kwargs)
    monkeypatch.setattr(os, "open", opening)
    assert StateStore(tmp_path).taint("s", {"channel": "web"})["tainted"]


def test_reads_refresh_retention_and_maintenance_removes_idle_files(tmp_path):
    store = StateStore(tmp_path)
    store.taint("active", {"channel": "web"})
    store.taint("idle", {"channel": "web"})
    for session in ("active", "idle"):
        os.utime(store.path(session), (time.time() - 8 * 86400,) * 2)
    assert store.get("active")["tainted"]
    store.maintain()
    assert store.path("active").exists()
    assert not store.path("idle").exists()


def test_maintenance_does_not_remove_a_locked_session(tmp_path):
    store = StateStore(tmp_path)
    store.taint("s", {"channel": "web"})
    os.utime(store.path("s"), (time.time() - 8 * 86400,) * 2)
    with store._lock("s"):
        assert store.sweep() == 0
    assert store.path("s").exists()
