"""
The outbox: hook-only data waiting for the database.

Most captured data has a second source (the transcript), so a failed database write is read
again later. Some data exists only in a hook's payload (the payload envelope itself, a
skill's shell command, a tool call's measured run time): it is put here and written by the
next drain instead of being lost.

Same pattern as the guardrails audit spool (src/guardrails/spool.py): one file per item,
written to a temporary name and renamed into place (atomic within one directory), so a
reader sees the whole item or no file, and a drain deletes exactly the files it wrote.

    put(kind, item)         the item (a JSON object) waits under ~/.cloudbyte/data/outbox/<kind>/
    put_bytes(kind, data)   the same for an item already encoded as JSON
    drain(conn)             each waiting item that is due is handed to its kind's handler,
                            oldest first; a handled item is deleted

What a handler's outcome does to its item:
    written                 deleted
    Later (what it refers to is not stored yet)
                            waits: tried again at the next drain, then after a growing pause
                            (RETRY_FIRST_SECONDS doubling, at most RETRY_MAX_SECONDS); the
                            retry count and the next due time are in the file name, so a drain
                            skips an item that is not due without reading it
    the database is busy    the kind stops for this drain (every item would fail the same way)
    any other error         the item is set aside in <kind>/failed/ and the drain goes on
The handler's partial writes are rolled back before the next item.

A kind's handler is registered with @handler(kind) in the module that owns the kind;
HANDLER_MODULES names that module so a drain can load it. Bounded: at most MAX_ITEMS per kind
(the oldest go first), MAX_AGE_DAYS from an item's creation (the time its name starts with),
and the same for set-aside items. Every item dropped this way is counted per kind and reason in
outbox/stats.json and logged. Never raises.

Hooks on the tool-call path put items, so importing this module and put_bytes() use nothing
but `os` and `time`; the drain side loads the rest when it runs.
"""

import os
import time

MAX_ITEMS = 2000
MAX_SET_ASIDE = 200
MAX_AGE_DAYS = 7
RETRY_FIRST_SECONDS = 30
RETRY_MAX_SECONDS = 3600
STALE_TEMP_SECONDS = 300
ITEM_SUFFIX = ".json"
TEMP_SUFFIX = ".tmp"
FAILED_DIR = "failed"
_RETRY_MARK = ".r"          # <created ns>-<random>.r<retries>-<due ns>.json

# Where items wait, below the home folder: paths.CLOUDBYTE_DIR / paths.DATA_SUBDIR / "outbox",
# spelled out so a put imports nothing (asserted equal to paths.get_data_dir() in tests).
_OUTBOX_RELATIVE_DIR = (".cloudbyte", "data", "outbox")

# kind -> the module that registers its handler (imported by a drain)
HANDLER_MODULES = {
    "hook_payload": "src.common.hook_payload_log",
    "tool_timing": "src.common.tool_facts",
    "agent_stop": "src.common.agent_facts",
    "session_event": "src.common.session_events",
}
_HANDLERS = {}


class Later(Exception):
    """Raised by a handler when its item cannot be written yet because what it refers to is
    not stored yet (a tool call the transcript has not been read for): the item waits (see the
    module docstring) and the drain goes on with the next one."""


def handler(kind: str):
    """Register the function that writes one waiting item of this kind: fn(conn, item). It
    raises Later when only this item has to wait; a busy database stops the kind's drain; any
    other exception sets the item aside."""
    def wrap(fn):
        _HANDLERS[kind] = fn
        return fn
    return wrap


def _directory(kind: str) -> str:
    return os.path.join(os.path.expanduser("~"), *_OUTBOX_RELATIVE_DIR, kind)


def outbox_dir(kind: str):
    """The kind's folder, as a Path."""
    from pathlib import Path
    return Path(_directory(kind))


def put(kind: str, item: dict) -> bool:
    """Make the item wait for the next drain. True when it was written."""
    try:
        import json
        data = json.dumps(item, separators=(",", ":"), default=str).encode("utf-8")
    except Exception as e:
        _warn(f"Outbox: could not keep a {kind} item: {e}")
        return False
    return put_bytes(kind, data)


def put_bytes(kind: str, data: bytes) -> bool:
    """Make an item already encoded as a JSON object wait for the next drain. True when it
    was written."""
    try:
        directory = _directory(kind)
        os.makedirs(directory, exist_ok=True)
        name = f"{time.time_ns():020d}-{os.urandom(4).hex()}"
        temp = os.path.join(directory, name + TEMP_SUFFIX)
        with open(temp, "wb") as f:
            f.write(data)
        os.replace(temp, os.path.join(directory, name + ITEM_SUFFIX))
        _enforce_cap(directory)
        return True
    except Exception as e:
        _warn(f"Outbox: could not keep a {kind} item: {e}")
        return False


def pending(kind=None) -> int:
    """How many items wait (of one kind, or all)."""
    kinds = [kind] if kind else list(HANDLER_MODULES)
    total = 0
    for k in kinds:
        try:
            with os.scandir(_directory(k)) as entries:
                total += sum(1 for entry in entries if entry.name.endswith(ITEM_SUFFIX))
        except OSError:
            pass
    return total


def drain(conn=None) -> int:
    """Write every waiting item that is due through its kind's handler, oldest first (see the
    module docstring for what each outcome does). Returns how many were written."""
    import importlib
    import json
    import sqlite3
    written = 0
    now = time.time_ns()
    oldest_kept = now - MAX_AGE_DAYS * 86400 * 10**9
    dropped = {}
    for kind, module in HANDLER_MODULES.items():
        directory = _directory(kind)
        _expire_set_aside(directory, oldest_kept, dropped.setdefault(kind, {}))
        try:
            names = sorted(e.name for e in os.scandir(directory) if e.is_file() and e.name.endswith(ITEM_SUFFIX))
        except OSError:
            continue
        due = []
        for name in names:
            created, retries, due_at = _parse_name(name)
            if created is not None and created < oldest_kept:
                _unlink(os.path.join(directory, name))
                _count_drop(dropped, kind, "expired")
            elif due_at <= now:
                due.append((name, retries))
        if not due:
            continue
        try:
            if kind not in _HANDLERS:
                importlib.import_module(module)
            write = _HANDLERS[kind]
            if conn is None:
                from src.db.manager import get_db_connection
                conn = get_db_connection()
            if getattr(conn, "in_transaction", False):
                conn.commit()            # the caller's own writes are its; a rollback below is the item's only
        except Exception as e:
            _warn(f"Outbox: no handler for {kind}: {e}")
            continue
        for name, retries in due:
            path = os.path.join(directory, name)
            try:
                with open(path, "rb") as f:
                    item = json.loads(f.read().decode("utf-8"))
            except FileNotFoundError:
                continue                     # another drain took it
            except (OSError, ValueError):
                _unlink(path)                # unreadable: it can never be written
                _count_drop(dropped, kind, "unreadable")
                continue
            try:
                write(conn, item)
                conn.commit()
            except Later:
                _rollback(conn)
                _retry_later(directory, name, retries + 1)
                continue
            except Exception as e:
                _rollback(conn)
                if isinstance(e, sqlite3.OperationalError) and any(w in str(e).lower() for w in ("locked", "busy")):
                    _warn(f"Outbox: the database is busy; {kind} items wait for the next drain: {e}")
                    break
                _set_aside(directory, name)
                _count_drop(dropped, kind, "failed")
                _warn(f"Outbox: a {kind} item could not be written and was set aside: {e}")
                continue
            _unlink(path)
            written += 1
    _record_drops(dropped)
    return written


def _parse_name(name: str):
    """(created ns, retries, due ns) of an item's file name; (None, 0, 0) for a name this
    module did not write."""
    stem = name[:-len(ITEM_SUFFIX)] if name.endswith(ITEM_SUFFIX) else name
    base, _, tag = stem.partition(_RETRY_MARK)
    try:
        created = int(base.split("-", 1)[0])
    except ValueError:
        return None, 0, 0
    try:
        retries, due_at = (int(part) for part in tag.split("-", 1)) if tag else (0, 0)
    except ValueError:
        retries, due_at = 0, 0
    return created, retries, due_at


def _retry_later(directory: str, name: str, retries: int) -> None:
    """Rename the item with its retry count and when it is next due: at once after the first
    Later, then RETRY_FIRST_SECONDS doubling up to RETRY_MAX_SECONDS."""
    base = name[:-len(ITEM_SUFFIX)].partition(_RETRY_MARK)[0]
    pause = 0 if retries <= 1 else min(RETRY_FIRST_SECONDS * 2 ** (retries - 2), RETRY_MAX_SECONDS)
    target = f"{base}{_RETRY_MARK}{retries}-{time.time_ns() + pause * 10**9:020d}{ITEM_SUFFIX}"
    try:
        os.replace(os.path.join(directory, name), os.path.join(directory, target))
    except OSError:
        pass


def _set_aside(directory: str, name: str) -> None:
    """Move an item its handler could not write into <kind>/failed/, for a look later."""
    try:
        failed = os.path.join(directory, FAILED_DIR)
        os.makedirs(failed, exist_ok=True)
        os.replace(os.path.join(directory, name), os.path.join(failed, name))
    except OSError:
        _unlink(os.path.join(directory, name))


def _expire_set_aside(directory: str, oldest_kept: int, counts: dict) -> None:
    """Delete set-aside items past MAX_AGE_DAYS, and the oldest beyond MAX_SET_ASIDE."""
    failed = os.path.join(directory, FAILED_DIR)
    try:
        names = sorted(e.name for e in os.scandir(failed) if e.name.endswith(ITEM_SUFFIX))
    except OSError:
        return
    keep = names[-MAX_SET_ASIDE:] if MAX_SET_ASIDE else []
    for name in names:
        created = _parse_name(name)[0]
        if name not in keep or (created is not None and created < oldest_kept):
            _unlink(os.path.join(failed, name))
            counts["set_aside_expired"] = counts.get("set_aside_expired", 0) + 1


def _rollback(conn) -> None:
    try:
        conn.rollback()
    except Exception:
        pass


def _unlink(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def _count_drop(dropped: dict, kind: str, reason: str) -> None:
    counts = dropped.setdefault(kind, {})
    counts[reason] = counts.get(reason, 0) + 1


def stats_path() -> str:
    """outbox/stats.json: per kind and reason, how many items were dropped or set aside."""
    return os.path.join(os.path.expanduser("~"), *_OUTBOX_RELATIVE_DIR, "stats.json")


def _record_drops(dropped: dict) -> None:
    """Add this drain's drops to stats.json and log them. Never raises."""
    dropped = {kind: counts for kind, counts in dropped.items() if counts}
    if not dropped:
        return
    try:
        import json
        path = stats_path()
        try:
            with open(path, "r", encoding="utf-8") as f:
                stats = json.load(f)
        except (OSError, ValueError):
            stats = {}
        for kind, counts in dropped.items():
            entry = stats.setdefault(kind, {})
            for reason, n in counts.items():
                entry[reason] = int(entry.get(reason, 0)) + n
            entry["last_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        temp = f"{path}.{os.getpid()}{TEMP_SUFFIX}"
        with open(temp, "w", encoding="utf-8") as f:
            json.dump(stats, f, indent=1)
        os.replace(temp, path)
    except Exception:
        pass
    _warn(f"Outbox: items dropped or set aside: {dropped}")


def _enforce_cap(directory: str) -> None:
    now = time.time()
    items = []
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.name.endswith(TEMP_SUFFIX):
                try:
                    if now - entry.stat().st_mtime > STALE_TEMP_SECONDS:
                        os.unlink(entry.path)
                except OSError:
                    pass
            elif entry.name.endswith(ITEM_SUFFIX):
                items.append(entry.name)
    excess = len(items) - MAX_ITEMS
    if excess <= 0:
        return
    for name in sorted(items)[:excess]:     # names start with the creation time: oldest first
        _unlink(os.path.join(directory, name))
    _record_drops({os.path.basename(directory): {"over_cap": excess}})


def _warn(message: str) -> None:
    """Log a warning. The logging setup is loaded only here: put() runs in hooks on the
    tool-call path, where importing it would cost every call. Never raises."""
    try:
        from src.common.logging import get_logger
        get_logger(__name__).warning(message)
    except Exception:
        pass
