"""
The sync change log: which synced rows were added, changed or deleted, in order.

Every insert, update and delete of a synced row leaves one entry in SYNC_CHANGE_LOG,
written by SQLite triggers, so every writer is covered: either client, and any plugin
version installed on the machine, without a writer having to remember to log.

The entry of a row is replaced on each change and gets a new, larger seq. seq is an
AUTOINCREMENT key, which SQLite never reuses, so a consumer that keeps the last seq it has
sent finds every row changed since, in commit order:

    SELECT seq, table_name, row_key, op FROM SYNC_CHANGE_LOG WHERE seq > ? ORDER BY seq LIMIT ?

and then reads each row's current values by its key (op 'upsert'), or removes it (op
'delete'). The log holds one entry per row, so its size follows the number of rows, not the
number of writes.

Every UPDATE statement that touches a row leaves an entry, so a writer should only update
when a value really changes (the data-capture writers do: src/db/capture_writers.py). An
update another writer makes without changing anything costs only a re-send of that row. The
triggers name only a table's key columns, so any other column can be added or dropped later.

The triggers can never fail a write: each one first deletes the row's old entry, then
inserts the new one, so no conflict can arise whatever conflict rule the statement that
fired it uses (SQLite applies the outer statement's rule to a trigger's own statements);
they use only core SQL functions and never write a NULL key; and ensure_sync_change_log()
recreates the log table if it is missing (a trigger that names a missing table would fail
every write to its table). Trigger names carry a version (TRIGGER_VERSION): a changed
trigger body gets a new version, and ensure_sync_change_log() replaces the old triggers.

Key format: the table's key column as text; for a two-column key, the two values joined by
U+001F (unit separator).

SYNC_SOURCE (key, value), set up with the log and never synced itself:
  source_id      this database's own id (32 hex characters), made once. seq only grows within
                 one database file, so a consumer that finds another id knows the file was
                 replaced and reads its log from the start.
  capture_since  when this database started the data capture (UTC ISO), set once, when
                 SYNC_SOURCE is created on a database that already held turns an earlier plugin
                 build stored (never added later). Those turns are not
                 captured again: a later read of an old transcript leaves them as they were
                 stored (src/integrations/claude/transcript_ingest.py), so the log carries no
                 history of them either. A new database has none: everything it reads is new.
Both values are written with INSERT OR IGNORE, so a copy running later never replaces them.
"""

import re
import sqlite3
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from src.common.logging import get_logger

logger = get_logger(__name__)

LOG_TABLE = "SYNC_CHANGE_LOG"
SOURCE_TABLE = "SYNC_SOURCE"

SOURCE_TABLE_DDL = """
CREATE TABLE IF NOT EXISTS SYNC_SOURCE (
    key   TEXT PRIMARY KEY,   -- source_id | capture_since
    value TEXT NOT NULL
)
"""

LOG_TABLE_DDL = """
CREATE TABLE IF NOT EXISTS SYNC_CHANGE_LOG (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,  -- never reused: a consumer's checkpoint
    table_name TEXT NOT NULL,
    row_key    TEXT NOT NULL,                      -- the row's key (two-column keys joined by U+001F)
    op         TEXT NOT NULL,                      -- upsert | delete
    changed_at TEXT NOT NULL,                      -- UTC ISO time of the change
    UNIQUE (table_name, row_key)
)
"""

_SEP = "char(31)"


def _single(column: str) -> str:
    return "COALESCE(CAST({r}.\"%s\" AS TEXT), '')" % column


def _pair(first: str, second: str) -> str:
    return "%s || %s || %s" % (_single(first), _SEP, _single(second))


def _key_columns(key_sql: str) -> List[str]:
    """The columns a key expression names."""
    return [part.split('"')[1] for part in key_sql.split('{r}.')[1:]]


# The synced tables and the key of each row. Adding a synced table is one line here.
# Local-only tables (raw payloads, field fingerprints, hook timings, transcript read
# positions, the raw log) are not synced and have no entry.
SYNCED_TABLES: Dict[str, str] = {
    "PROJECT": _single("project_id"),
    "SESSION": _single("session_id"),
    "USER_PROMPT": _single("prompt_id"),
    "RESPONSE": _single("message_id"),
    "THINKING": _single("thinking_id"),
    "TOOL": _single("tool_id"),
    "TOOL_TOKENS": _single("id"),
    "IO_TOKENS": _single("id"),
    "HOOK_OBSERVATION": _single("id"),
    "SECURITY_SCAN_EVENT": _single("event_id"),
    "TOOL_GUARDRAIL_EVENT": _single("event_id"),
    "ASSISTANT_MESSAGE": _single("message_id"),
    "MODEL_REQUEST": _single("message_id"),
    "AGENT": _single("agent_id"),
    "AGENT_RUN": _pair("agent_id", "jsonl_prompt_id"),
    "TURN_INPUT": _single("input_id"),
    "SESSION_EVENT": _single("event_id"),
    "SESSION_COST": _pair("session_id", "process_started_at"),
}

_NOW = "strftime('%Y-%m-%dT%H:%M:%fZ', 'now')"
TRIGGER_VERSION = "v1"
_OPS = (("insert", "INSERT", "NEW", "upsert"), ("update", "UPDATE", "NEW", "upsert"),
        ("delete", "DELETE", "OLD", "delete"))


def trigger_name(table: str, event: str) -> str:
    return f"sync_{TRIGGER_VERSION}_{table.lower()}_{event}"


_TRIGGER_NAME = re.compile(r"^sync_v(\d+)_(\w+)_(insert|update|delete)$")


def _older_own_trigger(name: str) -> bool:
    """Whether a trigger is one this module made in an older TRIGGER_VERSION, on a table it
    still logs. A newer plugin copy's triggers, triggers on tables only a newer copy logs, and
    anyone else's triggers are left alone: older copies on the same database never update, so
    they must never undo what a newer copy set up."""
    m = _TRIGGER_NAME.match(name)
    if not m:
        return False
    own_tables = {table.lower() for table in SYNCED_TABLES}
    return int(m.group(1)) < int(TRIGGER_VERSION[1:]) and m.group(2) in own_tables


def _trigger_body(table: str, key_sql: str, op: str) -> str:
    return (f"DELETE FROM {LOG_TABLE} WHERE table_name = '{table}' AND row_key = {key_sql}; "
            f"INSERT INTO {LOG_TABLE} (table_name, row_key, op, changed_at) "
            f"VALUES ('{table}', {key_sql}, '{op}', {_NOW});")


def ensure_sync_source(cursor: sqlite3.Cursor) -> None:
    """Create SYNC_SOURCE with this database's id; capture_since is decided once, when the table
    is created: set if the database already holds stored turns (see the module docstring), never
    added later (the schema setup runs again from many hooks: a new database's first prompts
    must not give it a capture start). Idempotent; the caller commits."""
    existed = cursor.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                             (SOURCE_TABLE,)).fetchone()
    cursor.execute(SOURCE_TABLE_DDL)
    cursor.execute(f"INSERT OR IGNORE INTO {SOURCE_TABLE} (key, value) VALUES ('source_id', lower(hex(randomblob(16))))")
    if existed:
        return
    has_prompts = cursor.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'USER_PROMPT'").fetchone()
    if has_prompts and cursor.execute("SELECT 1 FROM USER_PROMPT LIMIT 1").fetchone():
        cursor.execute(f"INSERT OR IGNORE INTO {SOURCE_TABLE} (key, value) VALUES ('capture_since', {_NOW})")


def needs_sync_source(conn: sqlite3.Connection) -> bool:
    """True for a database that has the log but no SYNC_SOURCE yet (set up by a build before
    it): one sqlite_master read."""
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (?, ?)",
                                        (LOG_TABLE, SOURCE_TABLE)).fetchall()}
    return LOG_TABLE in names and SOURCE_TABLE not in names


def capture_since(conn: sqlite3.Connection) -> Optional[float]:
    """capture_since as seconds since the epoch, or None (a new database, or no SYNC_SOURCE)."""
    try:
        row = conn.execute(f"SELECT value FROM {SOURCE_TABLE} WHERE key = 'capture_since'").fetchone()
    except sqlite3.Error:
        return None
    if not row or not row[0]:
        return None
    try:
        return datetime.fromisoformat(str(row[0]).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def ensure_sync_change_log(cursor: sqlite3.Cursor) -> int:
    """Create the log table and the triggers of every synced table that exists, and drop
    this module's triggers of an older TRIGGER_VERSION (never a newer version's, never those of
    a table it does not log, never anyone else's), and SYNC_SOURCE (ensure_sync_source).
    Idempotent: when everything is in place it costs one
    sqlite_master read and one PRAGMA per synced table. A table without its key columns (an
    older shape) gets no triggers. Returns how many triggers it created. The caller commits."""
    cursor.execute(LOG_TABLE_DDL)
    ensure_sync_source(cursor)
    rows = cursor.execute("SELECT name, type FROM sqlite_master WHERE type IN ('table', 'trigger')").fetchall()
    tables = {name for name, kind in rows if kind == "table"}
    triggers = {name for name, kind in rows if kind == "trigger"}
    expected = set()
    created = 0
    for table, key_sql in SYNCED_TABLES.items():
        if table not in tables:
            continue
        present = {r[1] for r in cursor.execute(f"PRAGMA table_info({table})").fetchall()}
        missing = [c for c in _key_columns(key_sql) if c not in present]
        if missing:
            # An older shape of the table: a trigger naming a missing column would fail every
            # write to it, so this table is not logged until it has its key.
            logger.warning(f"Sync change log: {table} has no {', '.join(missing)} column, not logged")
            continue
        for event, sql_event, row, op in _OPS:
            name = trigger_name(table, event)
            expected.add(name)
            if name not in triggers:
                cursor.execute(f"CREATE TRIGGER IF NOT EXISTS {name} AFTER {sql_event} ON {table} "
                               f"BEGIN {_trigger_body(table, key_sql.format(r=row), op)} END")
                created += 1
    for stale in sorted(t for t in triggers if t not in expected and _older_own_trigger(t)):
        cursor.execute(f"DROP TRIGGER IF EXISTS {stale}")
    if created:
        logger.info(f"Sync change log: {created} trigger(s) created")
    return created


def changes_since(conn: sqlite3.Connection, after_seq: int, limit: int = 500) -> List[Tuple[int, str, str, str]]:
    """The entries after a consumer's checkpoint, oldest first: (seq, table, row key, op)."""
    return conn.execute(f"SELECT seq, table_name, row_key, op FROM {LOG_TABLE} WHERE seq > ? ORDER BY seq LIMIT ?",
                        (after_seq, limit)).fetchall()


def split_key(row_key: str) -> List[str]:
    """The key values of an entry (one, or two for a two-column key)."""
    return row_key.split(chr(31))
