"""
File marks wait for evidence that a write happened.

The gate decides at PreToolUse, before a write runs, and the user may still
reject it (or another hook may block it). So the marks a write would make
(gate._mark_writes: mark, note) and the mark a clean session's Write would
lift (gate.unmark_overwrites) are staged here instead of written, keyed by the
call's tool_use_id, with a fingerprint of each target as it was before:

    ~/.cloudbyte/provguard/pending/<sha256(tool_use_id)>.json

The tool's own post hook (PostToolUse, PostToolUseFailure; Cursor postToolUse,
postToolUseFailure) settles the plan, comparing each target to its fingerprint:

    mark / note   applied to a target whose bytes changed, also after a failed
                  call: a failure can still leave modified bytes
    unmark        applied only after a call that succeeded and changed the file:
                  a verified full replacement by a clean session

    trust         an MCP server whose shown ask the developer approved
                  (trust.py), added once the call ran and succeeded

A target that did not change keeps the provenance it had. A call with no post
hook (rejected, blocked, interrupted) leaves its plan unsettled, and the daily
sweep removes it after STALE seconds, so nothing is marked for a write that
never happened. A call with no tool_use_id cannot be settled, so its plan is
applied at once, as before (marks only; an unmark needs the evidence).

Stdlib only: the post hooks check for a plan without importing the rest.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time

PENDING = "pending"
STALE = 86400
HASH_LIMIT = 8_000_000      # files larger than this are compared by size and mtime


def _directory() -> str:
    return os.path.join(os.path.expanduser("~"), ".cloudbyte", "provguard", PENDING)


def _path(tool_use_id: str) -> str:
    name = hashlib.sha256(str(tool_use_id).encode("utf-8", "surrogatepass")).hexdigest()
    return os.path.join(_directory(), name + ".json")


def fingerprint(path: str):
    """What a file is now: None when missing; a content hash, or size and mtime past HASH_LIMIT."""
    try:
        stat = os.stat(path)
    except OSError:
        return None
    if not os.path.isfile(path):
        return ["other", stat.st_mtime_ns]
    if stat.st_size > HASH_LIMIT:
        return ["big", stat.st_size, stat.st_mtime_ns]
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as stream:
            for block in iter(lambda: stream.read(1 << 20), b""):
                digest.update(block)
    except OSError:
        return ["unreadable", stat.st_size, stat.st_mtime_ns]
    return ["sha256", digest.hexdigest()]


def stage(tool_use_id: str | None, session_id: str, mark=(), note=(), unmark=(), trust=()) -> bool:
    """
    Keep what this call would mark, note or unmark until its post hook. Merges
    with a plan already staged for the same call (the gate stages once per
    install; Cursor runs both). False when there is no tool_use_id to settle by.
    `trust` holds "<server>\\t<tool>" entries an approved ask makes trusted (trust.py).
    """
    if not isinstance(tool_use_id, str) or not tool_use_id:
        return False
    path = _path(tool_use_id)
    plan = _load(path) or {"v": 1, "session": session_id, "at": time.time(),
                           "mark": [], "note": [], "unmark": [], "before": {}}
    plan.setdefault("trust", [])
    for entry in trust:
        if entry and entry not in plan["trust"]:
            plan["trust"].append(str(entry))
    for name, paths in (("mark", mark), ("note", note), ("unmark", unmark)):
        for p in paths:
            p = str(p)
            if p and p not in plan[name]:
                plan[name].append(p)
            if p and p not in plan["before"]:
                plan["before"][p] = fingerprint(p)
    os.makedirs(_directory(), exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=_directory(), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(plan, stream, ensure_ascii=True)
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except OSError:
            pass
    return True


def _load(path: str):
    try:
        with open(path, encoding="utf-8") as stream:
            plan = json.load(stream)
    except (OSError, ValueError):
        return None
    return plan if isinstance(plan, dict) and isinstance(plan.get("before"), dict) else None


def any_pending() -> bool:
    """Whether any plan waits (one directory listing): the post hooks' fast check."""
    try:
        with os.scandir(_directory()) as entries:
            return any(e.name.endswith(".json") for e in entries)
    except OSError:
        return False


def take(tool_use_id) -> dict | None:
    """Remove and return the plan staged for this call, or None."""
    if not isinstance(tool_use_id, str) or not tool_use_id:
        return None
    path = _path(tool_use_id)
    plan = _load(path)
    if plan is None:
        return None
    try:
        os.remove(path)
    except FileNotFoundError:
        return None     # another hook process settled it first
    except OSError:
        pass
    return plan


def outcome(plan: dict, failed: bool) -> tuple[list, list, list]:
    """(mark, note, unmark) the evidence supports: only targets whose bytes changed."""
    before = plan.get("before") or {}

    def changed(p):
        return p in before and fingerprint(p) != before[p]

    mark = [p for p in plan.get("mark") or () if changed(p)]
    note = [p for p in plan.get("note") or () if changed(p)]
    unmark = [] if failed else [p for p in plan.get("unmark") or () if changed(p)]
    return mark, note, unmark


def settle(tool_use_id, failed: bool = False) -> bool:
    """Apply the staged plan for this call (post hook). Never raises; True when one was applied."""
    try:
        plan = take(tool_use_id)
        if plan is None:
            return False
        if not failed and plan.get("trust"):
            # The asked-about tool ran: the developer approved it (trust.py).
            from . import trust
            for entry in plan["trust"]:
                server, _, tool = str(entry).partition("\t")
                trust.add(server, tool or None)
        mark, note, unmark = outcome(plan, failed)
        if mark or note or unmark:
            from . import files
            session = plan.get("session") or ""
            if unmark:
                files.unmark(unmark)
            if mark:
                files.mark(mark, session)
            if note:
                files.note(note, session)
        return True
    except Exception as exc:
        import logging
        logging.getLogger(__name__).warning("could not settle the file marks of a write: %s", exc)
        return False


def settle_raw(raw, failed: bool = False) -> None:
    """settle() from a post hook's raw input, parsed only when a plan waits. Never raises."""
    try:
        if not any_pending():
            return
        from .fastpath import _parse
        settle(_parse(raw).get("tool_use_id"), failed)
    except Exception:
        pass


def sweep(now: float | None = None) -> int:
    """Remove plans older than STALE: calls that never ran (rejected, blocked, interrupted)."""
    cutoff = (time.time() if now is None else now) - STALE
    removed = 0
    try:
        with os.scandir(_directory()) as entries:
            for entry in entries:
                try:
                    if entry.stat().st_mtime < cutoff:
                        os.remove(entry.path)
                        removed += 1
                except OSError:
                    pass
    except OSError:
        pass
    return removed
