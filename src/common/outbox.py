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
    drain(conn)             each waiting item is handed to its kind's handler, oldest first; a
                            handled item is deleted, a failing one waits for the next drain

A kind's handler is registered with @handler(kind) in the module that owns the kind;
HANDLER_MODULES names that module so a drain can load it. Bounded: at most MAX_ITEMS per kind
(the oldest go first) and MAX_AGE_DAYS. Never raises.

Hooks on the tool-call path put items, so importing this module and put_bytes() use nothing
but `os` and `time`; the drain side loads the rest when it runs.
"""

import os
import time

MAX_ITEMS = 2000
MAX_AGE_DAYS = 7
STALE_TEMP_SECONDS = 300
ITEM_SUFFIX = ".json"
TEMP_SUFFIX = ".tmp"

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
    not stored yet (a tool call the transcript has not been read for): the item waits and the
    drain goes on with the next one. Any other exception stops the kind's drain."""


def handler(kind: str):
    """Register the function that writes one waiting item of this kind: fn(conn, item). It
    raises when the item could not be written (the item then waits for the next drain); it
    raises Later when only this item has to wait."""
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
    """Write every waiting item through its kind's handler, oldest first. Returns how many
    were written. A kind whose handler fails stops there (the rest of it waits)."""
    import importlib
    import json
    written = 0
    for kind, module in HANDLER_MODULES.items():
        directory = outbox_dir(kind)
        try:
            files = sorted(p for p in directory.iterdir() if p.suffix == ITEM_SUFFIX)
        except OSError:
            continue
        if not files:
            continue
        try:
            if kind not in _HANDLERS:
                importlib.import_module(module)
            write = _HANDLERS[kind]
            if conn is None:
                from src.db.manager import get_db_connection
                conn = get_db_connection()
        except Exception as e:
            _warn(f"Outbox: no handler for {kind}: {e}")
            continue
        oldest_kept = time.time() - MAX_AGE_DAYS * 86400
        for path in files:
            try:
                if path.stat().st_mtime < oldest_kept:
                    path.unlink(missing_ok=True)
                    continue
                item = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                path.unlink(missing_ok=True)     # unreadable: it can never be written
                continue
            try:
                write(conn, item)
                conn.commit()
            except Later:
                continue
            except Exception as e:
                _warn(f"Outbox: a {kind} item waits for the next drain: {e}")
                break
            path.unlink(missing_ok=True)
            written += 1
    return written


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
    for name in sorted(items)[:max(excess, 0)]:     # names start with the time: oldest first
        try:
            os.unlink(os.path.join(directory, name))
        except OSError:
            pass


def _warn(message: str) -> None:
    """Log a warning. The logging setup is loaded only here: put() runs in hooks on the
    tool-call path, where importing it would cost every call. Never raises."""
    try:
        from src.common.logging import get_logger
        get_logger(__name__).warning(message)
    except Exception:
        pass
