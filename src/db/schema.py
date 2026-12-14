"""
Database Schema for CloudByte

Defines all tables and indexes for the CloudByte analytics system.
"""

import sqlite3
from datetime import datetime
from typing import Optional

from src.common.logging import get_logger
from src.db.manager import DatabaseManager
from src.common.paths import get_db_path, ensure_directories


logger = get_logger(__name__)


def get_db_path_from_user() -> str:
    """
    Prompt user for database path (for manual setup).
    Note: This is mainly for the original standalone script.
    For the plugin, we use the default path.

    Returns:
        str: Path to the database file
    """
    path = input("Enter full path where SQLite DB should be created (e.g., D:/data/claude.db): ").strip()

    if not path.endswith(".db"):
        path += ".db"

    import os
    os.makedirs(os.path.dirname(path), exist_ok=True)
    return path


def create_connection(db_path: str) -> sqlite3.Connection:
    """
    Create a database connection.

    Args:
        db_path: Path to the database file

    Returns:
        sqlite3.Connection: Database connection with foreign keys enabled
    """
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def create_tables(conn: sqlite3.Connection) -> None:
    """
    Create all database tables.

    Args:
        conn: Database connection
    """
    cursor = conn.cursor()

    # ---------------- PROJECT ----------------
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS PROJECT (
        project_id TEXT PRIMARY KEY,
        name TEXT,
        path TEXT,
        created_at DATETIME
    );
    """)

    # ---------------- SESSION ----------------
    # client: which plugin/IDE this session came from ('claude_code' | 'cursor').
    # Child tables never need their own copy - they all trace back to SESSION
    # via session_id/prompt_id, so a join is enough to attribute any row.
    # ended_at/end_reason/final_status: no Claude Code hook gives session-end
    # data at all - Cursor's sessionEnd hook does. duration_ms on that hook's
    # payload isn't trustworthy (a real capture showed 0 for a session that
    # ran for hours), so duration is computed from ended_at - created_at
    # instead of stored directly.
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS SESSION (
        session_id TEXT PRIMARY KEY,
        project_id TEXT,
        cwd TEXT,
        transcript_path TEXT,
        created_at DATETIME,
        ai_title TEXT,
        custom_title TEXT,
        client TEXT DEFAULT 'claude_code',
        ended_at DATETIME,
        end_reason TEXT,
        final_status TEXT,
        FOREIGN KEY (project_id) REFERENCES PROJECT(project_id)
    );
    """)

    # ---------------- RAW_LOG ----------------
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS RAW_LOG (
        id TEXT PRIMARY KEY,
        session_id TEXT,
        uuid TEXT,
        parent_uuid TEXT,
        type TEXT,
        raw_json TEXT,
        timestamp DATETIME,
        FOREIGN KEY (session_id) REFERENCES SESSION(session_id)
    );
    """)

    # ---------------- USER_PROMPT ----------------
    # prompt_id      : stable auto-gen UUID - URL key, never changes (Claude Code);
    #                  Cursor uses the hook's generation_id directly instead
    # jsonl_prompt_id: real ID from Claude Code JSONL - stored by stop() hook
    # entrypoint     : client used for this prompt (claude-vscode, claude-terminal, etc.)
    # client_version : app version at time of prompt - Claude Code version or Cursor version,
    #                  shared column across both clients (renamed from claude_version)
    # git_branch     : active git branch at time of prompt
    # mode           : autonomy mode for this turn - Claude Code's permission_mode
    #                  (default, auto, plan, etc.) or Cursor's composer_mode
    #                  (agent, ask, edit) - shared column across both clients
    #                  (renamed from permission_mode)
    # status         : completion status for this turn - Claude Code: NULL = normal,
    #                  'tool_use' = user denied tool, 'request' = user hit ESC;
    #                  Cursor: 'completed' or 'aborted' (renamed from interrupt_reason,
    #                  broadened into a shared column - vocabularies differ by client,
    #                  join against SESSION.client to interpret)
    # attachments    : JSON array of context attachments (files/rules) submitted with the prompt
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS USER_PROMPT (
        prompt_id TEXT PRIMARY KEY,
        session_id TEXT,
        uuid TEXT,
        parent_uuid TEXT,
        prompt TEXT,
        timestamp DATETIME,
        jsonl_prompt_id TEXT,
        entrypoint TEXT,
        client_version TEXT,
        git_branch TEXT,
        mode TEXT,
        status TEXT,
        attachments TEXT,
        FOREIGN KEY (session_id) REFERENCES SESSION(session_id)
    );
    """)

    # ---------------- RESPONSE ----------------
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS RESPONSE (
        message_id TEXT PRIMARY KEY,
        prompt_id TEXT,
        uuid TEXT,
        parent_uuid TEXT,
        response_text TEXT,
        model TEXT,
        timestamp DATETIME,
        FOREIGN KEY (prompt_id) REFERENCES USER_PROMPT(prompt_id)
    );
    """)

    # ---------------- THINKING ----------------
    # duration_ms: how long the thinking block took - no Claude Code hook
    # gives this, Cursor's afterAgentThought does
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS THINKING (
        thinking_id TEXT PRIMARY KEY,
        prompt_id TEXT,
        uuid TEXT,
        parent_uuid TEXT,
        content TEXT,
        signature TEXT,
        timestamp DATETIME,
        duration_ms INTEGER,
        FOREIGN KEY (prompt_id) REFERENCES USER_PROMPT(prompt_id)
    );
    """)

    # ---------------- TOOL ----------------
    # duration_ms: how long the tool call took - no Claude Code hook gives this,
    # Cursor's postToolUse does
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS TOOL (
        tool_id TEXT PRIMARY KEY,
        prompt_id TEXT,
        uuid TEXT,
        parent_uuid TEXT,
        tool_name TEXT,
        model TEXT,
        input_json TEXT,
        output_json TEXT,
        timestamp DATETIME,
        duration_ms INTEGER,
        FOREIGN KEY (prompt_id) REFERENCES USER_PROMPT(prompt_id)
    );
    """)

    # ---------------- IO_TOKENS ----------------
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS IO_TOKENS (
        id TEXT PRIMARY KEY,
        prompt_id TEXT,
        message_id TEXT,
        token_type TEXT,
        input_tokens INTEGER,
        cache_creation_tokens INTEGER,
        cache_read_tokens INTEGER,
        output_tokens INTEGER,
        FOREIGN KEY (prompt_id) REFERENCES USER_PROMPT(prompt_id),
        FOREIGN KEY (message_id) REFERENCES RESPONSE(message_id)
    );
    """)

    # ---------------- TOOL_TOKENS ----------------
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS TOOL_TOKENS (
        id TEXT PRIMARY KEY,
        tool_id TEXT,
        input_tokens INTEGER,
        cache_creation_tokens INTEGER,
        cache_read_tokens INTEGER,
        output_tokens INTEGER,
        FOREIGN KEY (tool_id) REFERENCES TOOL(tool_id)
    );
    """)

    # ---------------- HOOK_OBSERVATION ----------------
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS HOOK_OBSERVATION (
        id TEXT PRIMARY KEY,
        session_id TEXT,
        prompt_id TEXT,
        title TEXT,
        subtitle TEXT,
        narrative TEXT,
        text TEXT,
        facts TEXT,
        concepts TEXT,
        type TEXT,
        files_read TEXT,
        files_modified TEXT,
        content_hash TEXT,
        created_at DATETIME,
        FOREIGN KEY (session_id) REFERENCES SESSION(session_id),
        FOREIGN KEY (prompt_id) REFERENCES USER_PROMPT(prompt_id)
    );
    """)

    # ---------------- SECURITY_SCAN_EVENT ----------------
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS SECURITY_SCAN_EVENT (
        event_id      TEXT PRIMARY KEY,
        session_id    TEXT,
        scan_target   TEXT NOT NULL,
        prompt_hash   TEXT,
        masked_text   TEXT,
        findings_json TEXT,
        finding_count INTEGER DEFAULT 0,
        blocked       INTEGER DEFAULT 0,
        scan_ms       INTEGER,
        scan_strategy TEXT,
        timestamp     DATETIME,
        FOREIGN KEY (session_id) REFERENCES SESSION(session_id)
    );
    """)

    # ---------------- TOOL_GUARDRAIL_EVENT ----------------
    cursor.execute(TOOL_GUARDRAIL_EVENT_DDL)

    # ---------------- TRANSCRIPT_READ_STATE ----------------
    cursor.execute(TRANSCRIPT_READ_STATE_DDL)

    conn.commit()
    logger.info("Database tables created successfully")

# ── TOOL_GUARDRAIL_EVENT ──────────────────────────────────────────────────────
#
# One row per guardrail decision that earned an audit entry. Fall-throughs are
# not logged (TOOL already records every call); join to TOOL for denominators.
#
# Stores no raw tool_input (only its hash), file contents, command output or
# environment variables. `evidence` is masked and capped at 256 characters.
#
# session_id, prompt_id and tool_use_id have no foreign keys: an audit event is
# kept even when the row it points at is missing or late (a Cursor subagent has
# no SESSION row). Use LEFT JOIN.
#
# One constant, so create_tables() and migrate_schema() cannot drift apart.
TOOL_GUARDRAIL_EVENT_DDL = """
CREATE TABLE IF NOT EXISTS TOOL_GUARDRAIL_EVENT (
    event_id        TEXT PRIMARY KEY,
    session_id      TEXT,
    prompt_id       TEXT,          -- platform prompt id: Claude = USER_PROMPT.jsonl_prompt_id, Cursor generation_id = USER_PROMPT.prompt_id
    tool_use_id     TEXT,          -- correlates to TOOL.tool_id for user_decision
    tool_name       TEXT,
    platform        TEXT,          -- claude_code | cursor
    operation       TEXT,          -- taxonomy name, e.g. fs.delete.recursive
    rule_id         TEXT,          -- which rule fired: its `id`, or table#rank when it has none
    rule_rank       INTEGER,       -- its position in evaluation order
    reason          TEXT,          -- the rule's reason as shown (or the default for its action)
    profile_hash    TEXT,          -- which profile decided: 16 hex of SHA256 of its policy settings
    matcher_id      TEXT,          -- which library matcher detected it
    target          TEXT,          -- resolved path / host / mcp tool
    evidence        TEXT,          -- masked, capped at 256 chars
    command_name    TEXT,          -- tool family: aws | kubectl | git | rm
    tool_input_hash TEXT,          -- SHA256 of what the call acts on (ToolCall.subject); the input itself is never stored
    action          TEXT NOT NULL, -- allow | ask | deny, as the policy decided
    alert_level     TEXT,          -- critical | warn | info
    decision_source TEXT,          -- matcher | policy | fallthrough | disabled | error
    user_decision   TEXT,          -- approved | rejected | auto_denied | not_prompted (Cursor ask) | remembered (approved within its window) | NULL
    eval_ms         REAL,
    timestamp       DATETIME,
    policy_scope    TEXT,          -- which policy file decided: global | workspace | builtin
    workspace_root  TEXT,          -- for a workspace policy, its folder (normalised)
    module          TEXT,
    session_tainted INTEGER,
    taint_source    TEXT,
    tainted_at      TEXT,
    findings        TEXT,
    session_root    TEXT           -- the folder the session runs in (normalised), whichever file decided
);
"""

# Columns added to TOOL_GUARDRAIL_EVENT while the guardrails release was in
# development (workspace policies), as (name, type). Still schema v3 - the
# whole feature is one bump - so a database that created the table before
# these existed gets them from migrate_schema(), which also runs on every Stop.
# SECURITY_SCAN_EVENT columns that arrived after the table did (security v2):
# which profile decided, where the session ran, which client. Additive and
# nullable; added by add_security_scan_event_columns().
SECURITY_SCAN_EVENT_ADDED_COLUMNS = (
    ("platform", "TEXT"),
    ("prompt_id", "TEXT"),
    ("profile_hash", "TEXT"),           # the deciding profile's fingerprint
    ("policy_scope", "TEXT"),           # global | workspace
    ("workspace_root", "TEXT"),         # the deciding workspace profile's folder
    ("session_root", "TEXT"),           # the folder the session ran in
    ("policy_sources_json", "TEXT"),    # every profile that applied
)

TOOL_GUARDRAIL_EVENT_ADDED_COLUMNS = (("policy_scope", "TEXT"), ("workspace_root", "TEXT"),
                                     ("session_root", "TEXT"), ("module", "TEXT"),
                                     ("session_tainted", "INTEGER"), ("taint_source", "TEXT"),
                                     ("tainted_at", "TEXT"), ("findings", "TEXT"))


# ── TRANSCRIPT_READ_STATE ─────────────────────────────────────────────────────
#
# How far the Stop hook and the UserPromptSubmit recovery have read each Claude
# Code transcript, so they read only what is new (see
# src/integrations/claude/transcript_window.py). One row per transcript file and
# reader: each reader keeps its own position, so each does exactly what its full
# read did whichever runs first. Holds byte offsets, hashes and prompt ids only:
# no transcript text.
#
# A cache: a missing or unusable row only means the next run reads the whole
# file, as before. Rows not updated for 35 days are deleted (Claude Code
# deletes its transcripts after 30 days by default).
TRANSCRIPT_READ_STATE_DDL = """
CREATE TABLE IF NOT EXISTS TRANSCRIPT_READ_STATE (
    transcript_path TEXT NOT NULL,     -- normalised absolute path of the main transcript
    reader          TEXT NOT NULL,     -- stop | recovery
    read_offset     INTEGER NOT NULL,  -- next read starts here: the first byte of a prompt line
    head_len        INTEGER NOT NULL,  -- how many leading bytes head_hash covers
    head_hash       TEXT NOT NULL,     -- BLAKE2b of the file's first head_len bytes
    before_hash     TEXT NOT NULL,     -- BLAKE2b of the up to 4096 bytes before read_offset
    prompt_offsets  TEXT NOT NULL,     -- JSON {promptId: offset of its prompt line}
    subagents       TEXT,              -- JSON {file name: {size, pids}}, the Stop reader only
    updated_at      TEXT NOT NULL,     -- UTC ISO time
    PRIMARY KEY (transcript_path, reader)
);
"""


# Schema version tracked via SQLite's built-in PRAGMA user_version (an
# integer stored in the DB file header - no extra table needed). Bump this
# whenever a new block is added to migrate_schema() below; that's the only
# code change required to get it applied everywhere automatically, since
# DatabaseManager.ensure_schema_initialized() is the single choke point
# that compares this against the stored value on every process's first
# connection and re-runs migrate_schema() only when behind.
CURRENT_SCHEMA_VERSION = 4


def get_schema_version(conn: sqlite3.Connection) -> int:
    """Read the schema version stamped on this DB file (0 if never set)."""
    return conn.execute("PRAGMA user_version").fetchone()[0]


def set_schema_version(conn: sqlite3.Connection, version: int) -> None:
    """Stamp the schema version onto this DB file. PRAGMA doesn't accept ? params."""
    conn.execute(f"PRAGMA user_version = {int(version)}")
    conn.commit()


def _safe_alter(cursor: sqlite3.Cursor, sql: str, log_msg: str, changes: list, record: dict) -> None:
    """
    Run an ALTER TABLE migration step, tolerating the case where a
    concurrent process (another hook invocation) already applied the same
    change a moment earlier - SQLite raises OperationalError ("duplicate
    column name" / column already renamed) rather than a lock error in
    that race, so retry_on_lock-style handling doesn't cover it.

    Appends a record of what happened (applied or lost the race) to
    `changes`, so the caller can write a full audit trail once the whole
    migration finishes - see append_migration_log() in migration_log.py.
    """
    try:
        cursor.execute(sql)
        logger.info(log_msg)
        changes.append({**record, "status": "applied"})
    except sqlite3.OperationalError as e:
        logger.debug(f"Migration step skipped (likely already applied concurrently): {sql!r} - {e}")
        changes.append({**record, "status": "skipped_concurrent", "error": str(e)})


def migrate_schema(conn: sqlite3.Connection) -> list:
    """
    Apply schema migrations for existing databases.
    Safe to run on any database - skips if column already exists.

    Returns a list of change records describing what was actually applied
    (or lost a concurrent race) this run, for the migration history log.
    """
    changes: list = []
    cursor = conn.cursor()
    cursor.execute("PRAGMA table_info(USER_PROMPT)")
    columns = [row[1] for row in cursor.fetchall()]

    if "jsonl_prompt_id" not in columns:
        _safe_alter(cursor, "ALTER TABLE USER_PROMPT ADD COLUMN jsonl_prompt_id TEXT",
                    "Migration: added jsonl_prompt_id column to USER_PROMPT", changes,
                    {"table": "USER_PROMPT", "action": "add_column", "column": "jsonl_prompt_id"})
    if "entrypoint" not in columns:
        _safe_alter(cursor, "ALTER TABLE USER_PROMPT ADD COLUMN entrypoint TEXT",
                    "Migration: added entrypoint column to USER_PROMPT", changes,
                    {"table": "USER_PROMPT", "action": "add_column", "column": "entrypoint"})
    if "client_version" not in columns:
        if "claude_version" in columns:
            _safe_alter(cursor, "ALTER TABLE USER_PROMPT RENAME COLUMN claude_version TO client_version",
                        "Migration: renamed claude_version to client_version in USER_PROMPT", changes,
                        {"table": "USER_PROMPT", "action": "rename_column", "from": "claude_version", "to": "client_version"})
        else:
            _safe_alter(cursor, "ALTER TABLE USER_PROMPT ADD COLUMN client_version TEXT",
                        "Migration: added client_version column to USER_PROMPT", changes,
                        {"table": "USER_PROMPT", "action": "add_column", "column": "client_version"})
    if "git_branch" not in columns:
        _safe_alter(cursor, "ALTER TABLE USER_PROMPT ADD COLUMN git_branch TEXT",
                    "Migration: added git_branch column to USER_PROMPT", changes,
                    {"table": "USER_PROMPT", "action": "add_column", "column": "git_branch"})
    if "mode" not in columns:
        if "permission_mode" in columns:
            _safe_alter(cursor, "ALTER TABLE USER_PROMPT RENAME COLUMN permission_mode TO mode",
                        "Migration: renamed permission_mode to mode in USER_PROMPT", changes,
                        {"table": "USER_PROMPT", "action": "rename_column", "from": "permission_mode", "to": "mode"})
        else:
            _safe_alter(cursor, "ALTER TABLE USER_PROMPT ADD COLUMN mode TEXT",
                        "Migration: added mode column to USER_PROMPT", changes,
                        {"table": "USER_PROMPT", "action": "add_column", "column": "mode"})
    if "status" not in columns:
        if "interrupt_reason" in columns:
            _safe_alter(cursor, "ALTER TABLE USER_PROMPT RENAME COLUMN interrupt_reason TO status",
                        "Migration: renamed interrupt_reason to status in USER_PROMPT", changes,
                        {"table": "USER_PROMPT", "action": "rename_column", "from": "interrupt_reason", "to": "status"})
        else:
            _safe_alter(cursor, "ALTER TABLE USER_PROMPT ADD COLUMN status TEXT",
                        "Migration: added status column to USER_PROMPT", changes,
                        {"table": "USER_PROMPT", "action": "add_column", "column": "status"})
    if "attachments" not in columns:
        _safe_alter(cursor, "ALTER TABLE USER_PROMPT ADD COLUMN attachments TEXT",
                    "Migration: added attachments column to USER_PROMPT", changes,
                    {"table": "USER_PROMPT", "action": "add_column", "column": "attachments"})

    cursor.execute("PRAGMA table_info(TOOL)")
    tool_columns = [row[1] for row in cursor.fetchall()]
    if "duration_ms" not in tool_columns:
        _safe_alter(cursor, "ALTER TABLE TOOL ADD COLUMN duration_ms INTEGER",
                    "Migration: added duration_ms column to TOOL", changes,
                    {"table": "TOOL", "action": "add_column", "column": "duration_ms"})

    cursor.execute("PRAGMA table_info(THINKING)")
    thinking_columns = [row[1] for row in cursor.fetchall()]
    if "duration_ms" not in thinking_columns:
        _safe_alter(cursor, "ALTER TABLE THINKING ADD COLUMN duration_ms INTEGER",
                    "Migration: added duration_ms column to THINKING", changes,
                    {"table": "THINKING", "action": "add_column", "column": "duration_ms"})

    cursor.execute("PRAGMA table_info(SESSION)")
    session_columns = [row[1] for row in cursor.fetchall()]

    if "ai_title" not in session_columns:
        _safe_alter(cursor, "ALTER TABLE SESSION ADD COLUMN ai_title TEXT",
                    "Migration: added ai_title column to SESSION", changes,
                    {"table": "SESSION", "action": "add_column", "column": "ai_title"})
    if "custom_title" not in session_columns:
        _safe_alter(cursor, "ALTER TABLE SESSION ADD COLUMN custom_title TEXT",
                    "Migration: added custom_title column to SESSION", changes,
                    {"table": "SESSION", "action": "add_column", "column": "custom_title"})
    if "client" not in session_columns:
        _safe_alter(cursor, "ALTER TABLE SESSION ADD COLUMN client TEXT DEFAULT 'claude_code'",
                    "Migration: added client column to SESSION (backfilled existing rows as 'claude_code')", changes,
                    {"table": "SESSION", "action": "add_column", "column": "client"})
    if "transcript_path" not in session_columns:
        if "jsonl_file" in session_columns:
            _safe_alter(cursor, "ALTER TABLE SESSION RENAME COLUMN jsonl_file TO transcript_path",
                        "Migration: renamed jsonl_file to transcript_path in SESSION", changes,
                        {"table": "SESSION", "action": "rename_column", "from": "jsonl_file", "to": "transcript_path"})
        else:
            _safe_alter(cursor, "ALTER TABLE SESSION ADD COLUMN transcript_path TEXT",
                        "Migration: added transcript_path column to SESSION", changes,
                        {"table": "SESSION", "action": "add_column", "column": "transcript_path"})
    if "ended_at" not in session_columns:
        _safe_alter(cursor, "ALTER TABLE SESSION ADD COLUMN ended_at DATETIME",
                    "Migration: added ended_at column to SESSION", changes,
                    {"table": "SESSION", "action": "add_column", "column": "ended_at"})
    if "end_reason" not in session_columns:
        _safe_alter(cursor, "ALTER TABLE SESSION ADD COLUMN end_reason TEXT",
                    "Migration: added end_reason column to SESSION", changes,
                    {"table": "SESSION", "action": "add_column", "column": "end_reason"})
    if "final_status" not in session_columns:
        _safe_alter(cursor, "ALTER TABLE SESSION ADD COLUMN final_status TEXT",
                    "Migration: added final_status column to SESSION", changes,
                    {"table": "SESSION", "action": "add_column", "column": "final_status"})

    # SECURITY_SCAN_EVENT table (added in 0.1.29+, renamed from SECURITY_FINDING)
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='SECURITY_FINDING'")
    if cursor.fetchone():
        # Rename old table to new name
        _safe_alter(cursor, "ALTER TABLE SECURITY_FINDING RENAME TO SECURITY_SCAN_EVENT",
                    "Migration: renamed SECURITY_FINDING to SECURITY_SCAN_EVENT", changes,
                    {"table": "SECURITY_FINDING", "action": "rename_table", "to": "SECURITY_SCAN_EVENT"})
        cursor.execute("DROP INDEX IF EXISTS idx_security_session")
        cursor.execute("DROP INDEX IF EXISTS idx_security_target")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_security_session ON SECURITY_SCAN_EVENT(session_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_security_target ON SECURITY_SCAN_EVENT(scan_target)")
    else:
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='SECURITY_SCAN_EVENT'")
        if not cursor.fetchone():
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS SECURITY_SCAN_EVENT (
                    event_id      TEXT PRIMARY KEY,
                    session_id    TEXT,
                    scan_target   TEXT NOT NULL,
                    prompt_hash   TEXT,
                    masked_text   TEXT,
                    findings_json TEXT,
                    finding_count INTEGER DEFAULT 0,
                    blocked       INTEGER DEFAULT 0,
                    scan_ms       INTEGER,
                    scan_strategy TEXT,
                    timestamp     DATETIME,
                    FOREIGN KEY (session_id) REFERENCES SESSION(session_id)
                )
            """)
            logger.info("Migration: created SECURITY_SCAN_EVENT table")
            changes.append({"table": "SECURITY_SCAN_EVENT", "action": "create_table", "status": "applied"})

    # Rename event_id column alias - old rows used finding_id, add event_id if missing
    cursor.execute("PRAGMA table_info(SECURITY_SCAN_EVENT)")
    sse_cols = [row[1] for row in cursor.fetchall()]
    if sse_cols and "event_id" not in sse_cols and "finding_id" in sse_cols:
        # SQLite doesn't support RENAME COLUMN before 3.25; recreate is safest but
        # for now just alias via a view - old rows remain readable as event_id via INSERT
        logger.info("Migration: SECURITY_SCAN_EVENT has finding_id column (legacy), continuing")

    # ── v2: drop the LLM task-queue / summary subsystem ──────────────────────
    # These three tables were written only by the removed worker pipeline:
    #   TASK_QUEUE      - task rows for the LLM worker
    #   SESSION_SUMMARY - LLM-generated session summaries (never populated)
    #   OBSERVATION     - LLM-generated observations (never populated; the live
    #                     store is HOOK_OBSERVATION, written by the MCP tool on
    #                     both the Claude Code and Cursor paths)
    #
    # Runs last so the column renames above still see the schema they expect.
    # _safe_alter (not a bare execute) for two reasons: it tolerates the
    # OperationalError raised when a concurrent hook drops the same table a
    # moment earlier, and it records the change so the drop shows up in
    # migration_history.jsonl - this is the most destructive step in the
    # project's history and must not be silent.
    #
    # NOTE: create_indexes() must not contain idx_task_queue_* statements. It is
    # called immediately after this function by ensure_schema_initialized(), and
    # indexing a dropped table raises "no such table" - which would abort before
    # set_schema_version() and leave the DB migrating forever.
    for _legacy in ("TASK_QUEUE", "SESSION_SUMMARY", "OBSERVATION"):
        _safe_alter(
            cursor,
            f"DROP TABLE IF EXISTS {_legacy}",
            f"Migration: dropped legacy table {_legacy}",
            changes,
            {"table": _legacy, "action": "drop_table"},
        )

    # ── v3: tool guardrails audit table ──────────────────────────────────────
    # Purely additive: a new table and its indexes, safe on any database.
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='TOOL_GUARDRAIL_EVENT'")
    if not cursor.fetchone():
        cursor.execute(TOOL_GUARDRAIL_EVENT_DDL)
        logger.info("Migration: created TOOL_GUARDRAIL_EVENT table")
        changes.append({"table": "TOOL_GUARDRAIL_EVENT", "action": "create_table", "status": "applied"})

    # ── v3, later in development: which policy file decided ──────────────────
    add_guardrail_event_columns(cursor, changes)
    add_security_scan_event_columns(cursor, changes)

    # ── v4: where the transcript readers stopped ─────────────────────────────
    # Purely additive: a new table, safe on any database.
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='TRANSCRIPT_READ_STATE'")
    if not cursor.fetchone():
        cursor.execute(TRANSCRIPT_READ_STATE_DDL)
        logger.info("Migration: created TRANSCRIPT_READ_STATE table")
        changes.append({"table": "TRANSCRIPT_READ_STATE", "action": "create_table", "status": "applied"})

    conn.commit()
    return changes


def add_missing_columns(cursor: sqlite3.Cursor, table: str, columns, changes: list | None = None) -> None:
    """
    Add each (name, sql_type) in `columns` that `table` does not have yet:
    additive, nullable columns that arrived after the table did. One PRAGMA
    when nothing is missing; a concurrent process adding the same column first
    is tolerated (_safe_alter). The caller commits.
    """
    cursor.execute(f"PRAGMA table_info({table})")
    existing = {row[1] for row in cursor.fetchall()}
    for name, sql_type in columns:
        if name not in existing:
            _safe_alter(
                cursor,
                f"ALTER TABLE {table} ADD COLUMN {name} {sql_type}",
                f"Migration: added {table}.{name}",
                [] if changes is None else changes,
                {"table": table, "column": name, "action": "add_column"},
            )


def add_security_scan_event_columns(cursor: sqlite3.Cursor, changes: list | None = None) -> None:
    """
    Add SECURITY_SCAN_EVENT_ADDED_COLUMNS to an existing SECURITY_SCAN_EVENT.
    Part of migrate_schema(), and also called by the security writer before it
    inserts (the schema version did not move). Nothing to do when the table
    does not exist yet - its DDL creates it. The caller commits.
    """
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='SECURITY_SCAN_EVENT'")
    if cursor.fetchone():
        add_missing_columns(cursor, "SECURITY_SCAN_EVENT", SECURITY_SCAN_EVENT_ADDED_COLUMNS, changes)


def add_guardrail_event_columns(cursor: sqlite3.Cursor, changes: list | None = None) -> None:
    """
    Add the TOOL_GUARDRAIL_EVENT columns that arrived after the table did
    (TOOL_GUARDRAIL_EVENT_ADDED_COLUMNS): additive and nullable. Part of
    migrate_schema(), and also called by the guardrails drain before it
    inserts, since the schema version did not move and a v3 database would
    otherwise only gain them on the next full migration. One PRAGMA when
    nothing is missing. The caller commits.
    """
    add_missing_columns(cursor, "TOOL_GUARDRAIL_EVENT", TOOL_GUARDRAIL_EVENT_ADDED_COLUMNS, changes)


def create_indexes(conn: sqlite3.Connection) -> None:
    """
    Create database indexes for performance.

    Args:
        conn: Database connection
    """
    cursor = conn.cursor()

    # Indexes for foreign key relationships
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_session_project ON SESSION(project_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_prompt_session ON USER_PROMPT(session_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_response_prompt ON RESPONSE(prompt_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_tool_prompt ON TOOL(prompt_id);")

    # Indexes for HOOK_OBSERVATION
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_hook_obs_session ON HOOK_OBSERVATION(session_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_hook_obs_prompt ON HOOK_OBSERVATION(prompt_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_security_session ON SECURITY_SCAN_EVENT(session_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_security_target ON SECURITY_SCAN_EVENT(scan_target);")

    # Indexes for TOOL_GUARDRAIL_EVENT - session for the per-session view,
    # operation for "which operations fire most", tool_use_id and prompt_id for
    # the TOOL and USER_PROMPT lookups the drain makes.
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_guardrail_session ON TOOL_GUARDRAIL_EVENT(session_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_guardrail_operation ON TOOL_GUARDRAIL_EVENT(operation);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_guardrail_tool_use ON TOOL_GUARDRAIL_EVENT(tool_use_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_guardrail_prompt ON TOOL_GUARDRAIL_EVENT(prompt_id);")

    # Indexes for UUID lookups
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_uuid_raw ON RAW_LOG(uuid);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_parent_uuid_raw ON RAW_LOG(parent_uuid);")

    # Indexes for token tables
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_io_prompt ON IO_TOKENS(prompt_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_io_message ON IO_TOKENS(message_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_tool_tokens_tool ON TOOL_TOKENS(tool_id);")

    cursor.execute("CREATE INDEX IF NOT EXISTS idx_prompt_jsonl_id ON USER_PROMPT(jsonl_prompt_id);")

    conn.commit()
    logger.info("Database indexes created successfully")


def initialize_database(db_path: Optional[str] = None) -> None:
    """
    Initialize the database with tables and indexes.

    Args:
        db_path: Optional custom database path. Uses default if not provided.
    """
    if db_path is None:
        db_path = str(get_db_path())
    else:
        # Ensure custom path directory exists
        import os
        os.makedirs(os.path.dirname(db_path), exist_ok=True)

    conn = create_connection(db_path)
    create_tables(conn)
    migrate_schema(conn)  
    create_indexes(conn)
    conn.close()

    logger.info(f"Database initialized at: {db_path}")


def initialize_database_with_manager(db_manager: DatabaseManager) -> None:
    """
    Initialize database using the DatabaseManager.

    Args:
        db_manager: DatabaseManager instance
    """
    ensure_directories()
    conn = db_manager.get_connection()
    create_tables(conn)
    migrate_schema(conn)
    create_indexes(conn)
    logger.info(f"Database initialized at: {db_manager.db_path}")


class DatabaseSchema:
    """
    Helper class for database schema operations.
    """

    # Table names
    TABLE_PROJECT = "PROJECT"
    TABLE_SESSION = "SESSION"
    TABLE_RAW_LOG = "RAW_LOG"
    TABLE_USER_PROMPT = "USER_PROMPT"
    TABLE_RESPONSE = "RESPONSE"
    TABLE_THINKING = "THINKING"
    TABLE_TOOL = "TOOL"
    TABLE_IO_TOKENS = "IO_TOKENS"
    TABLE_TOOL_TOKENS = "TOOL_TOKENS"
    TABLE_HOOK_OBSERVATION = "HOOK_OBSERVATION"
    TABLE_SECURITY_SCAN_EVENT = "SECURITY_SCAN_EVENT"
    TABLE_TOOL_GUARDRAIL_EVENT = "TOOL_GUARDRAIL_EVENT"

    # All tables. MUST stay in sync with create_tables() - verify_schema() below
    # returns False if any entry is missing, and ensure_schema_initialized()
    # responds by calling create_tables(), which would recreate anything listed
    # here. Leaving a dropped table in this list silently resurrects it on the
    # next hook invocation.
    #
    # HOOK_OBSERVATION and SECURITY_SCAN_EVENT were previously absent - the two
    # tables that matter most were never actually verified.
    ALL_TABLES = [
        TABLE_PROJECT,
        TABLE_SESSION,
        TABLE_RAW_LOG,
        TABLE_USER_PROMPT,
        TABLE_RESPONSE,
        TABLE_THINKING,
        TABLE_TOOL,
        TABLE_IO_TOKENS,
        TABLE_TOOL_TOKENS,
        TABLE_HOOK_OBSERVATION,
        TABLE_SECURITY_SCAN_EVENT,
        TABLE_TOOL_GUARDRAIL_EVENT,
    ]

    @classmethod
    def table_exists(cls, conn: sqlite3.Connection, table_name: str) -> bool:
        """
        Check if a table exists in the database.

        Args:
            conn: Database connection
            table_name: Name of the table to check

        Returns:
            bool: True if table exists
        """
        cursor = conn.cursor()
        cursor.execute("""
            SELECT name FROM sqlite_master
            WHERE type='table' AND name=?
        """, (table_name,))
        return cursor.fetchone() is not None

    @classmethod
    def get_all_tables(cls, conn: sqlite3.Connection) -> list[str]:
        """
        Get all table names in the database.

        Args:
            conn: Database connection

        Returns:
            list[str]: List of table names
        """
        cursor = conn.cursor()
        cursor.execute("""
            SELECT name FROM sqlite_master
            WHERE type='table'
            ORDER BY name
        """)
        return [row[0] for row in cursor.fetchall()]

    @classmethod
    def verify_schema(cls, conn: sqlite3.Connection) -> bool:
        """
        Verify that all required tables exist.

        Args:
            conn: Database connection

        Returns:
            bool: True if all tables exist
        """
        for table in cls.ALL_TABLES:
            if not cls.table_exists(conn, table):
                logger.warning(f"Missing table: {table}")
                return False
        return True


def main():
    """Main function for standalone database initialization."""
    print("=== Claude JSONL Analytics DB Creator ===")

    db_path = get_db_path_from_user()
    conn = create_connection(db_path)

    create_tables(conn)
    migrate_schema(conn)
    create_indexes(conn)

    conn.close()

    print(f"\nDatabase created successfully at:\n{db_path}")


if __name__ == "__main__":
    main()
 