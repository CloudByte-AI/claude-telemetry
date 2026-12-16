"""Bounded session state, serialized across parallel hook processes."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
import uuid
import logging
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _screen_flags(source: dict) -> tuple[bool, bool]:
    """(hot, unclean) for a taint source by its shield verdict, `screen` (link.flags)."""
    from .link import flags
    return flags(source.get("screen") if isinstance(source, dict) else None)


def _identity(stat) -> tuple | None:
    """A lock file's identity (device and file id), or None where the file system has no file ids."""
    return (stat.st_dev, stat.st_ino) if stat.st_ino else None


class StateStore:
    def __init__(self, root: Path | None = None):
        if root is None:
            from .config import directory
            root = directory()
        self.root = root
        self.sessions = root / "sessions"
        self.sessions.mkdir(parents=True, exist_ok=True)

    def path(self, session_id: str) -> Path:
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("session id is missing")
        return self.sessions / (hashlib.sha256(session_id.encode()).hexdigest() + ".json")

    def _lock(self, session_id: str):
        return self._file_lock(self.path(session_id).with_suffix(".lock"))

    @contextmanager
    def _file_lock(self, lock: Path, blocking: bool = True):
        deadline = time.monotonic() + 5
        token = uuid.uuid4().hex
        while True:
            try:
                fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="ascii") as stream:
                    stream.write(token)
                    stream.flush()
                    identity = _identity(os.fstat(stream.fileno()))
                break
            except (FileExistsError, PermissionError):
                if self._break_stale(lock):
                    continue
                if not blocking:
                    yield False
                    return
                if time.monotonic() >= deadline:
                    raise TimeoutError("session lock is busy")
                time.sleep(0.01)
        try:
            yield True
        finally:
            # Release only our own lock, not one taken after ours was broken as
            # stale. The file's identity says so without reading it back: on
            # Windows, opening a just-written file can wait ~20 ms on the virus
            # scanner, on every gate decision.
            try:
                if identity is not None:
                    mine = _identity(os.stat(lock)) == identity
                else:
                    mine = lock.read_text(encoding="ascii") == token
                if mine:
                    lock.unlink(missing_ok=True)
            except FileNotFoundError:
                pass

    @staticmethod
    def _break_stale(lock: Path) -> bool:
        """
        Remove a lock older than 30 s. It is renamed to a unique name first, so
        of two processes that both saw it stale only one gets it; the other's
        rename fails. If what was renamed turns out to be a fresh lock (taken
        between the check and the rename), it is put back.
        """
        try:
            seen = lock.stat()
            if time.time() - seen.st_mtime <= 30:
                return False
            aside = lock.with_name(f"{lock.name}.{uuid.uuid4().hex}.stale")
            os.rename(lock, aside)
        except OSError:
            return False
        try:
            if aside.stat().st_mtime_ns != seen.st_mtime_ns:
                try:
                    os.link(aside, lock)    # fails if the lock was taken again meanwhile
                except OSError:
                    pass
            aside.unlink(missing_ok=True)
        except OSError:
            pass
        return True

    def marker(self, session_id: str) -> Path:
        """Written without the lock when a taint could not be saved: the session stays tainted."""
        return self.path(session_id).with_suffix(".tainted")

    def _marked(self, session_id: str) -> dict:
        marker = self.marker(session_id)
        try:
            source = json.loads(marker.read_text(encoding="utf-8"))
            if not isinstance(source, dict) or not isinstance(source.get("channel"), str):
                raise ValueError("unreadable marker")
        except (OSError, ValueError):
            source = {"channel": "untrusted content", "at": None}
        hot, unclean = _screen_flags(source)
        return {"tainted": True, "sources": [source], "tainted_at": source.get("at"), "cleared_at": None,
                "hot": hot, "unclean": unclean}

    def get(self, session_id: str) -> dict:
        # Serialize retention refresh with writers and the sweeper. A resumed
        # session remains active even when it reads only local tool results.
        marker = self.marker(session_id)
        try:
            with self._lock(session_id):
                data = self._read(session_id)
                path = self.path(session_id)
                if path.exists():
                    path.touch()
                if marker.exists():
                    marker.touch()
        except Exception:
            if marker.exists():
                return self._marked(session_id)
            raise
        if not data["tainted"] and marker.exists():
            return self._marked(session_id)
        return data

    def _read(self, session_id: str) -> dict:
        path = self.path(session_id)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"tainted": False, "sources": [], "tainted_at": None, "cleared_at": None}
        if not isinstance(data, dict) or type(data.get("tainted")) is not bool or not isinstance(data.get("sources"), list):
            raise ValueError("session state is corrupt")
        return data

    def _write(self, session_id: str, data: dict):
        fd, temporary = tempfile.mkstemp(dir=self.sessions, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(data, stream, ensure_ascii=True)
                stream.flush()
                os.fsync(stream.fileno())
            deadline = time.monotonic() + 0.5
            while True:
                try:
                    os.replace(temporary, self.path(session_id))
                    break
                except PermissionError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)
        finally:
            Path(temporary).unlink(missing_ok=True)

    def taint(self, session_id: str, source: dict) -> dict:
        self.path(session_id)    # a missing session id is an error, not a fallback
        try:
            with self._lock(session_id):
                data = self._read(session_id)
                first = not data["tainted"] and not self.marker(session_id).exists()
                if first:
                    data["tainted_at"] = now_iso()
                data["tainted"] = True
                # The shield's verdict on this source (src/provguard/link.py), kept past the 20-source cap.
                hot, unclean = _screen_flags(source)
                data["hot"] = bool(data.get("hot")) or hot
                data["unclean"] = (not first and data.get("unclean") is not False) or unclean
                if len(data["sources"]) < 20:
                    data["sources"].append({**source, "at": now_iso()})
                self._write(session_id, data)
            return {**data, "_first_taint": first}
        except Exception as exc:
            # Corrupt state, a lock that never frees, a permission error: the
            # taint must still hold. The marker needs neither the lock nor the file.
            logging.getLogger(__name__).warning("session state not saved; writing taint marker: %s", exc)
            marker = self.marker(session_id)
            first = not marker.exists()
            entry = {**source, "at": now_iso()}
            marker.parent.mkdir(parents=True, exist_ok=True)
            with open(marker, "w", encoding="utf-8") as stream:
                json.dump(entry, stream, ensure_ascii=True, default=str)
            hot, unclean = _screen_flags(entry)
            return {"tainted": True, "sources": [entry], "tainted_at": entry["at"], "cleared_at": None,
                    "hot": hot, "unclean": unclean, "_first_taint": first}

    def clear(self, session_id: str) -> dict:
        with self._lock(session_id):
            try:
                data = self._read(session_id)
            except (OSError, ValueError) as exc:
                # The developer's way out must work on a corrupt or unreadable file.
                logging.getLogger(__name__).warning("session state unreadable; replacing it: %s", exc)
                data = {"tainted": False, "sources": [], "tainted_at": None, "cleared_at": None}
            data.update(tainted=False, sources=[], cleared_at=now_iso(), hot=False, unclean=False)
            self._write(session_id, data)
            self.marker(session_id).unlink(missing_ok=True)
            return data

    def sweep(self) -> int:
        removed = 0
        cutoff = time.time() - 7 * 86400
        for path in self.sessions.glob("*.json"):
            try:
                if path.stat().st_mtime >= cutoff:
                    continue
                with self._file_lock(path.with_suffix(".lock"), blocking=False) as acquired:
                    if acquired and path.stat().st_mtime < cutoff:
                        path.unlink(missing_ok=True)
                        removed += 1
            except FileNotFoundError:
                pass
        for marker in self.sessions.glob("*.tainted"):
            try:
                if marker.stat().st_mtime < cutoff:
                    with self._file_lock(marker.with_suffix(".lock"), blocking=False) as acquired:
                        if acquired and marker.stat().st_mtime < cutoff:
                            marker.unlink(missing_ok=True)
            except FileNotFoundError:
                pass
        for seen in self.sessions.glob("*.seen"):     # files.remember: untrusted passages read
            try:
                if seen.stat().st_mtime < cutoff:
                    seen.unlink(missing_ok=True)
            except OSError:
                pass
        for aside in self.sessions.glob("*.stale"):
            try:
                if aside.stat().st_mtime < cutoff:
                    aside.unlink(missing_ok=True)
            except OSError:
                pass
        try:
            from .pending import sweep as sweep_pending
            sweep_pending()     # staged marks of writes that never ran (rejected, blocked)
        except Exception:
            pass
        return removed

    def maintain(self):
        """Sweep at most daily across hook processes, outside the tool gate."""
        marker = self.root / ".last-sweep"
        try:
            if marker.exists() and time.time() - marker.stat().st_mtime < 86400:
                return
            with self._file_lock(self.root / ".sweep.lock", blocking=False) as acquired:
                if not acquired:
                    return
                if marker.exists() and time.time() - marker.stat().st_mtime < 86400:
                    return
                self.sweep()
                marker.touch()
        except OSError as exc:
            logging.getLogger(__name__).warning("session cleanup postponed: %s", exc)
