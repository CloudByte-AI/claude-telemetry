"""
The capture sweep: finish what a session left behind when no later hook of its own will.

A session that crashed, was killed, or had its window closed without SessionEnd leaves two
gaps no hook of that session can close: the transcript's last turn may be unread (no Stop
followed it), and the session has no end time. The sweep closes both, from a later session:

  - SessionStart calls start_in_background(): at most once per SWEEP_EVERY_SECONDS, a
    detached process (`python -m src.main capture_sweep`) runs run_sweep(), so session start
    never waits for it;
  - run_sweep() reads, through the normal transcript ingest, every Claude Code transcript
    that changed after its last read and has been idle for IDLE_SECONDS (a session still
    writing is left to its own hooks), and gives a session that is no longer active (not in
    the active-session registry, or stale there) the end time of its transcript's last
    record, with end_reason 'no_session_end'.

Bounded: at most MAX_TRANSCRIPTS transcripts and BUDGET_SECONDS per run, the most recently
changed first. Never raises to its caller. Kill switch: CLOUDBYTE_CAPTURE_SWEEP_DISABLED.
"""

import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

from src.common.logging import get_logger

logger = get_logger(__name__)

KILL_SWITCH_ENV = "CLOUDBYTE_CAPTURE_SWEEP_DISABLED"
SWEEP_EVERY_SECONDS = 10 * 60
IDLE_SECONDS = 10 * 60
RECENT_DAYS = 7
MAX_TRANSCRIPTS = 20
BUDGET_SECONDS = 60
END_REASON = "no_session_end"
_TRUTHY = ("1", "true", "yes", "on")
_PLUGIN_ROOT = Path(__file__).resolve().parents[3]


def disabled() -> bool:
    return os.environ.get(KILL_SWITCH_ENV, "").strip().lower() in _TRUTHY


def _stamp_path() -> Path:
    from src.common.paths import get_data_dir
    return Path(get_data_dir()) / "capture_sweep.stamp"


def start_in_background() -> bool:
    """Start a sweep in a detached process unless one started within SWEEP_EVERY_SECONDS.
    Never raises; True when one was started."""
    try:
        if disabled():
            return False
        stamp = _stamp_path()
        if stamp.exists() and time.time() - stamp.stat().st_mtime < SWEEP_EVERY_SECONDS:
            return False
        stamp.parent.mkdir(parents=True, exist_ok=True)
        stamp.write_text(datetime.now(timezone.utc).isoformat(), encoding="utf-8")
        command = [sys.executable, "-m", "src.main", "capture_sweep"]
        if sys.platform == "win32":
            # As the dashboard and the package repair start: `start /B` keeps the process
            # alive after the hook that started it exits; no console window.
            subprocess.Popen(f'start /B "" {subprocess.list2cmdline(command)}', shell=True, cwd=str(_PLUGIN_ROOT),
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             creationflags=subprocess.CREATE_NO_WINDOW)
        else:
            subprocess.Popen(command, cwd=str(_PLUGIN_ROOT), start_new_session=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception as e:
        logger.debug(f"Capture sweep not started: {e}")
        return False


def _session_active(session_id: str, now: float) -> bool:
    """True while the session is in the active-session registry and not stale there."""
    try:
        from src.common.session_registry import STALE_AFTER_SECONDS, last_seen
        seen = last_seen(session_id)
        return seen is not None and now - seen.timestamp() <= STALE_AFTER_SECONDS
    except Exception:
        return True    # unknown: do not end a session that may still run


def _last_record_time(path: str) -> Optional[str]:
    from src.integrations.claude.transcript_window import tail_fields
    return tail_fields(path, keys=("timestamp",)).get("timestamp")


def run_sweep(now: Optional[float] = None, budget_seconds: float = BUDGET_SECONDS,
              max_transcripts: int = MAX_TRANSCRIPTS) -> Dict[str, int]:
    """One sweep (see the module docstring). Returns counts for the log line."""
    counts = {"read": 0, "ended": 0, "errors": 0, "purged": 0}
    started = time.monotonic()
    now = time.time() if now is None else now
    try:
        from src.common.time_utils import to_ist
        from src.db.manager import get_db_connection
        from src.integrations.claude.transcript_ingest import ingest_transcript
        conn = get_db_connection()
        sessions = conn.execute(
            "SELECT session_id, transcript_path, ended_at FROM SESSION "
            "WHERE COALESCE(client, 'claude_code') = 'claude_code' AND transcript_path IS NOT NULL").fetchall()
        candidates = []
        for session_id, path, ended_at in sessions:
            try:
                mtime = os.path.getmtime(path) if path and os.path.isabs(path) else None
            except OSError:
                mtime = None
            if mtime is None or now - mtime > RECENT_DAYS * 86400:
                continue
            candidates.append((mtime, session_id, path, ended_at))
        for mtime, session_id, path, ended_at in sorted(candidates, reverse=True)[:max_transcripts]:
            if time.monotonic() - started > budget_seconds:
                break
            idle = now - mtime >= IDLE_SECONDS
            try:
                if idle and _changed_since_read(conn, path, mtime):
                    ingest_transcript(path, session_id, "stop", conn=conn)
                    counts["read"] += 1
                if idle and ended_at is None and not _session_active(session_id, now):
                    last = _last_record_time(path)
                    if last:
                        conn.execute("UPDATE SESSION SET ended_at = ?, end_reason = ? "
                                     "WHERE session_id = ? AND ended_at IS NULL", (to_ist(last), END_REASON, session_id))
                        conn.commit()
                        counts["ended"] += 1
            except Exception as e:
                counts["errors"] += 1
                logger.warning(f"Capture sweep: {session_id}: {e}")
        # Envelopes and hook timings past their retention (src/common/hook_payload_log.py).
        from src.common.hook_payload_log import purge
        counts["purged"] = purge(conn)
    except Exception as e:
        counts["errors"] += 1
        logger.warning(f"Capture sweep failed: {e}")
    return counts


def _changed_since_read(conn, path: str, mtime: float) -> bool:
    """True when the transcript changed after the Stop reader last saved its position, or
    it has never been read."""
    from src.integrations.claude.transcript_window import _key
    row = conn.execute("SELECT updated_at FROM TRANSCRIPT_READ_STATE WHERE transcript_path = ? AND reader = 'stop'",
                       (_key(path),)).fetchone()
    if not row:
        return True
    try:
        read_at = datetime.strptime(row[0], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except (TypeError, ValueError):
        return True
    return mtime > read_at
