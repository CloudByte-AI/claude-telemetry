"""
The outbox: hook-only data waiting for the database.

Most captured data has a second source (the transcript), so a failed database write is read
again later. Some data exists only in a hook's payload (the payload envelope itself, a
skill's shell command): when its write fails (the database locked or unreadable), it is put
here and written by the next drain instead of being lost.

Same pattern as the guardrails audit spool (src/guardrails/spool.py): one file per item,
written to a temporary name and renamed into place (atomic within one directory), so a
reader sees the whole item or no file, and a drain deletes exactly the files it wrote.

    put(kind, item)     the item (a JSON object) waits under ~/.cloudbyte/data/outbox/<kind>/
    drain(conn)         each waiting item is handed to its kind's handler, oldest first; a
                        handled item is deleted, a failing one waits for the next drain

A kind's handler is registered with @handler(kind) in the module that owns the kind;
HANDLER_MODULES names that module so a drain can load it. Bounded: at most MAX_ITEMS per kind
(the oldest go first) and MAX_AGE_DAYS. Never raises.
"""

import importlib
import json
import os
import time
import uuid
from pathlib import Path
from typing import Callable, Dict, Optional

from src.common.logging import get_logger

logger = get_logger(__name__)

MAX_ITEMS = 2000
MAX_AGE_DAYS = 7
STALE_TEMP_SECONDS = 300
ITEM_SUFFIX = ".json"
TEMP_SUFFIX = ".tmp"

# kind -> the module that registers its handler (imported by a drain)
HANDLER_MODULES: Dict[str, str] = {
    "hook_payload": "src.common.hook_payload_log",
}
_HANDLERS: Dict[str, Callable] = {}


def handler(kind: str) -> Callable[[Callable], Callable]:
    """Register the function that writes one waiting item of this kind: fn(conn, item). It
    raises when the item could not be written (the item then waits for the next drain)."""
    def wrap(fn: Callable) -> Callable:
        _HANDLERS[kind] = fn
        return fn
    return wrap


def outbox_dir(kind: str) -> Path:
    from src.common.paths import get_data_dir
    return Path(get_data_dir()) / "outbox" / kind


def put(kind: str, item: dict) -> bool:
    """Make the item wait for the next drain. True when it was written."""
    try:
        directory = outbox_dir(kind)
        directory.mkdir(parents=True, exist_ok=True)
        name = f"{time.time_ns():020d}-{uuid.uuid4().hex[:8]}"
        temp = directory / (name + TEMP_SUFFIX)
        temp.write_text(json.dumps(item, separators=(",", ":"), default=str), encoding="utf-8")
        os.replace(temp, directory / (name + ITEM_SUFFIX))
        _enforce_cap(directory)
        return True
    except Exception as e:
        logger.warning(f"Outbox: could not keep a {kind} item: {e}")
        return False


def pending(kind: Optional[str] = None) -> int:
    """How many items wait (of one kind, or all)."""
    kinds = [kind] if kind else list(HANDLER_MODULES)
    total = 0
    for k in kinds:
        try:
            total += sum(1 for p in outbox_dir(k).iterdir() if p.suffix == ITEM_SUFFIX)
        except OSError:
            pass
    return total


def drain(conn=None) -> int:
    """Write every waiting item through its kind's handler, oldest first. Returns how many
    were written. A kind whose handler fails stops there (the rest of it waits)."""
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
            logger.warning(f"Outbox: no handler for {kind}: {e}")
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
            except Exception as e:
                logger.warning(f"Outbox: a {kind} item waits for the next drain: {e}")
                break
            path.unlink(missing_ok=True)
            written += 1
    return written


def _enforce_cap(directory: Path) -> None:
    now = time.time()
    items = []
    for path in directory.iterdir():
        if path.suffix == TEMP_SUFFIX:
            try:
                if now - path.stat().st_mtime > STALE_TEMP_SECONDS:
                    path.unlink(missing_ok=True)
            except OSError:
                pass
        elif path.suffix == ITEM_SUFFIX:
            items.append(path)
    excess = len(items) - MAX_ITEMS
    for path in sorted(items)[:max(excess, 0)]:     # names start with the time: oldest first
        path.unlink(missing_ok=True)
