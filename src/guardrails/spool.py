"""
Audit spool - one file per event.

Keeps SQLite off the hot path: the hook writes the event here, and a later hook
that nobody is waiting on drains it into TOOL_GUARDRAIL_EVENT (see db_writer).

One file per event, not one shared append-only file, because many processes and
threads write at once and appends are not atomic on Windows. Each event is
written to a temporary name and renamed into place (atomic within one
directory), so a reader sees the whole event or no file, and the drain deletes
exactly the files it read, so a write that lands mid-drain is not lost.

Deferred to drain time: masking evidence (the masker is too heavy to import on
every tool call; the spool sits beside the database in ~/.cloudbyte and evidence
is capped at 256 characters) and user_decision (see db_writer).
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path

from src.common.paths import get_guardrails_dir

SPOOL_DIRNAME = "audit_spool"
EVENT_SUFFIX = ".json"
TEMP_SUFFIX = ".tmp"

# Bounds disk use if the drain never runs. When exceeded, the OLDEST events are
# dropped, since recent events are the ones worth keeping.
MAX_SPOOL_FILES = 5000

# A temp file older than this was abandoned by a writer that died mid-write.
STALE_TEMP_SECONDS = 300

# Injection-defence (provguard) events wait in their own folder until the sync
# agent can upload module metadata (it writes AGENT_CAPABLE_MARKER). Until then
# the drain never reads them, and their own, smaller cap applies, so held rows
# can neither crowd out Guardrails events nor be re-parsed by every drain.
HELD_DIRNAME = "provguard"
MAX_HELD_FILES = 2000
AGENT_CAPABLE_MARKER = ".agent-capable"


def spool_dir() -> Path:
    return get_guardrails_dir() / SPOOL_DIRNAME


def held_dir() -> Path:
    return spool_dir() / HELD_DIRNAME


def agent_capable() -> bool:
    """Whether the sync agent uploads provguard rows (~/.cloudbyte/provguard/.agent-capable). Never raises."""
    try:
        return (get_guardrails_dir().parent / "provguard" / AGENT_CAPABLE_MARKER).is_file()
    except Exception:
        return False


# Set by the drain while the agent cannot take provguard rows: readers that do
# not say otherwise then leave the held folder unread. A context variable, not
# an argument, so the drain's read stays `read_batch()`.
_held_hidden: ContextVar[bool] = ContextVar("cloudbyte_spool_held_hidden", default=False)


@contextmanager
def held_rows_hidden(hidden: bool = True):
    """Within this block, read_batch() and remove_unreadable() skip the held folder when `hidden`."""
    token = _held_hidden.set(hidden)
    try:
        yield
    finally:
        _held_hidden.reset(token)


def _directories(held: bool | None) -> list[Path]:
    if held is None:
        held = not _held_hidden.get()
    return [spool_dir(), held_dir()] if held else [spool_dir()]


def _session_root(call) -> str | None:
    """
    The folder the session runs in, normalised as workspace files name it,
    whichever policy file decided. Lets a decision made by the global profile
    still be placed in the workspace it happened in. None when the platform
    gave neither a session folder nor a working directory.
    """
    raw = getattr(call, "workspace_root", None) or getattr(call, "cwd", None)
    if not raw:
        return None
    try:
        from src.guardrails.workspaces import normalise_root
        return normalise_root(raw)
    except Exception:
        return None


def _event_id(decision, call) -> str:
    """The same decision on the same tool call is one event, whichever copy of the plugin
    recorded it (two installed copies both run the hook): the id is a hash of the hook, the
    session, the tool_use_id, the input and the decision, and the drain keeps the first. A
    call without a tool_use_id (some Cursor hooks) has nothing to recognise a repeat by, so
    each evaluation keeps a random id. Reads every field defensively (a model check's call
    has no hook name) and never raises: an event is never lost to its id."""
    try:
        if not getattr(call, "tool_use_id", None):
            return str(uuid.uuid4())
        key = "|".join(str(part or "") for part in (
            getattr(call, "platform", None), getattr(call, "hook_event", None), getattr(call, "session_id", None),
            call.tool_use_id, getattr(call, "subject_hash", None), getattr(decision, "rule_id", None),
            getattr(decision, "operation", None), getattr(decision, "action", None)))
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]
    except Exception:
        return str(uuid.uuid4())


def _row(decision, call) -> dict:
    return {
        "event_id": _event_id(decision, call),
        "session_id": call.session_id,
        "prompt_id": call.prompt_id,
        "tool_use_id": call.tool_use_id,
        "tool_name": call.tool_name,
        "platform": call.platform,
        "operation": decision.operation,
        "rule_id": decision.rule_id,
        "rule_rank": decision.rule_rank,
        "reason": decision.reason_text or None,
        "profile_hash": decision.profile_hash,
        "matcher_id": decision.matcher_id,
        "target": decision.target,
        "evidence": decision.evidence,
        "command_name": decision.command_name,
        "tool_input_hash": call.subject_hash,
        "action": decision.action,
        "alert_level": decision.alert_level,
        "decision_source": decision.source,
        "policy_scope": decision.policy_scope,
        "workspace_root": decision.workspace_root,
        "session_root": _session_root(call),
        # Not a column: tells the drain an ask was never shown (see db_writer).
        "prompted": decision.prompted,
        # Known now for a remembered ask (approved within its window); every
        # other outcome is resolved by the drain (db_writer).
        "user_decision": "remembered" if getattr(decision, "remembered", False) else None,
        "eval_ms": decision.eval_ms,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "module": decision.module,
        "session_tainted": decision.session_tainted,
        "taint_source": decision.taint_source,
        "tainted_at": decision.tainted_at,
        "findings": list(decision.findings) if decision.findings else None,
    }


def append_event(decision, call) -> bool:
    """
    Spool one decision. Returns True when the event was written.

    Never raises: an audit failure must never affect the tool call.
    """
    if decision.module_decisions:
        # Adapters still record once, including HTTP and Cursor transports.
        # Unwrap before recursing so every module gets exactly one row.
        from dataclasses import replace
        outcomes = [append_event(replace(d, module_decisions=(),
                                        prompted=d.prompted and (d.action != "ask" or
                                            (decision.action == "ask" and not decision.remembered and call.remembers_approvals))), call)
                    for d in decision.module_decisions]
        return all(outcomes)
    temporary = None
    try:
        held = getattr(decision, "module", "guardrails") == "provguard"
        directory = held_dir() if held else spool_dir()
        directory.mkdir(parents=True, exist_ok=True)
        row = _row(decision, call)

        # Timestamp first so a plain name sort is chronological. The wall clock
        # can tick as coarsely as 15.6 ms (Windows), so a system-wide
        # high-resolution counter orders events within one tick; the event id
        # makes the name unique across processes writing in the same instant.
        stem = (f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f')}-{time.perf_counter_ns():020d}"
                f"-{row['event_id']}")
        final = directory / f"{stem}{EVENT_SUFFIX}"
        temporary = directory / f"{stem}{TEMP_SUFFIX}"

        temporary.write_text(json.dumps(row, default=str), encoding="utf-8")
        os.replace(temporary, final)       # atomic within one directory
        temporary = None

        _enforce_cap(directory, MAX_HELD_FILES if held else MAX_SPOOL_FILES)
        return True
    except Exception:
        if temporary is not None:
            try:
                os.remove(temporary)
            except Exception:
                pass
        return False


def has_events() -> bool:
    """
    Whether anything is waiting to be drained. Cheap (one directory listing,
    no imports), so a hook can skip the drain - and its database work -
    when the spool is empty. Never raises. Held provguard events count only
    once the agent can take them.
    """
    try:
        if any(spool_dir().glob(f"*{EVENT_SUFFIX}")):
            return True
        return agent_capable() and any(held_dir().glob(f"*{EVENT_SUFFIX}"))
    except Exception:
        return False


def read_batch(held: bool | None = None) -> list[tuple[Path, dict]]:
    """
    Every spooled event with the file it came from, oldest first. Never raises.

    The path lets the drain delete exactly what it wrote to the database.
    Unparseable files are skipped here; remove_unreadable() deletes them.
    Held provguard rows are included unless `held=False`, or (by default)
    inside held_rows_hidden(), which the drain uses while the agent cannot
    take them yet.
    """
    batch: list[tuple[Path, dict]] = []

    files: list[Path] = []
    for directory in _directories(held):
        try:
            if directory.exists():
                files.extend(directory.glob(f"*{EVENT_SUFFIX}"))
        except Exception:
            continue
    # Names start with the write time, so a name sort is chronological across both folders.
    files.sort(key=lambda path: path.name)

    for path in files:
        try:
            batch.append((path, json.loads(path.read_text(encoding="utf-8"))))
        except Exception:
            continue
    return batch


def read_events() -> list[dict]:
    """Every spooled row, oldest first. Never raises."""
    return [row for _, row in read_batch()]


def remove(paths) -> None:
    """Delete exactly these spool files. Never raises."""
    for path in set(paths):
        try:
            os.remove(path)
        except Exception:
            pass


def remove_unreadable(held: bool | None = None) -> int:
    """
    Delete event files that will never parse, plus abandoned temp files.

    Returns how many were removed. A temp file counts as abandoned only once it
    is old enough that no live writer could still be about to rename it.
    The held provguard folder is skipped exactly when read_batch() skips it.
    """
    removed = 0
    now = datetime.now(timezone.utc).timestamp()
    for directory in _directories(held):
        if not directory.exists():
            continue
        try:
            for path in directory.glob(f"*{EVENT_SUFFIX}"):
                try:
                    json.loads(path.read_text(encoding="utf-8"))
                except Exception:
                    try:
                        os.remove(path)
                        removed += 1
                    except Exception:
                        pass
            for path in directory.glob(f"*{TEMP_SUFFIX}"):
                try:
                    if now - path.stat().st_mtime > STALE_TEMP_SECONDS:
                        os.remove(path)
                        removed += 1
                except Exception:
                    pass
        except Exception:
            pass
    return removed


def hold(paths) -> None:
    """
    Move provguard rows written by an older plugin into the shared spool over
    to the held folder, so later drains stop parsing them. Never raises.
    """
    moved = False
    for path in paths:
        try:
            directory = held_dir()
            directory.mkdir(parents=True, exist_ok=True)
            os.replace(path, directory / Path(path).name)
            moved = True
        except Exception:
            pass
    if moved:
        _enforce_cap(held_dir(), MAX_HELD_FILES)


def clear() -> None:
    """Remove every spooled event, held ones included. Never raises. Tests and resets only."""
    remove(path for path, _ in read_batch(held=True))
    remove_unreadable(held=True)


def _enforce_cap(directory: Path, limit: int = MAX_SPOOL_FILES) -> None:
    """
    Drop the oldest events once `directory` holds more than `limit`. Runs after
    every append, so it lists names only (no Path objects) and sorts only when
    something must go: a held folder at its cap holds thousands of files.
    """
    try:
        with os.scandir(directory) as entries:
            names = [entry.name for entry in entries if entry.name.endswith(EVENT_SUFFIX)]
        excess = len(names) - limit
        if excess > 0:
            names.sort()
            remove(os.path.join(directory, name) for name in names[:excess])
    except Exception:
        pass
