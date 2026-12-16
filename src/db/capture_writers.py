"""
SQL writes of the data-capture pipeline (schema v5 tables, and the legacy tables'
rows as the transcript ingest fills them).

Every write is keyed by Claude Code's own ids and is safe to repeat:
  - a row is inserted once; a later write only fills empty columns or updates the
    values that a later read knows better (status, role, usage);
  - a row is never moved to another prompt or session (copied history from a resumed
    or forked session must not re-parent it);
  - an update runs only when it changes a value: every update of a synced row is a change
    the sync change log records (src/db/sync_change_log.py), and a no-op would re-send it;
  - nothing here commits: the caller commits once per ingest.

Content is stored exactly as the 0.1.51 Stop path stored it (TOOL.input_json and
output_json are JSON text of a JSON string), so readers of those columns see no change.
"""

import json
import os
import sqlite3
from typing import Any, Dict, Iterable, Optional, Tuple

# The order in which turn outcomes override each other.
OUTCOME_PRIORITY = {"unknown": 0, "completed": 1, "api_error": 2, "interrupted": 3}


def _upsert(cur: sqlite3.Cursor, table: str, keys: Tuple[str, ...], row: Dict[str, Any], *,
            fill: Iterable[str] = (), latest: Iterable[str] = (), overwrite: Iterable[str] = (),
            stamp: Iterable[str] = ()) -> None:
    """INSERT a row, or on a key conflict UPDATE only when a value changes:
      fill       a value fills an empty column, never replaces one;
      latest     a non-NULL value replaces a different one;
      overwrite  the new value (NULL included) replaces a different one;
      stamp      set with any change, but never a change by itself (e.g. updated_at).
    Columns in none of these are written by the INSERT only."""
    fill, latest, overwrite, stamp = list(fill), list(latest), list(overwrite), list(stamp)
    columns = list(keys) + [c for c in row if c not in keys]
    sets = ([f"{c} = COALESCE({table}.{c}, excluded.{c})" for c in fill]
            + [f"{c} = COALESCE(excluded.{c}, {table}.{c})" for c in latest]
            + [f"{c} = excluded.{c}" for c in overwrite + stamp])
    changed = ([f"({table}.{c} IS NULL AND excluded.{c} IS NOT NULL)" for c in fill]
               + [f"(excluded.{c} IS NOT NULL AND excluded.{c} IS NOT {table}.{c})" for c in latest]
               + [f"(excluded.{c} IS NOT {table}.{c})" for c in overwrite])
    sql = f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({', '.join('?' * len(columns))})"
    if sets:
        sql += f" ON CONFLICT({', '.join(keys)}) DO UPDATE SET {', '.join(sets)} WHERE {' OR '.join(changed) or '0'}"
    else:
        sql += f" ON CONFLICT({', '.join(keys)}) DO NOTHING"
    cur.execute(sql, tuple(_scalar(row.get(c)) for c in columns))


def _scalar(value: Any) -> Any:
    """A value a column can hold. Values come from client files whose shape can change; one
    that is not text, a number or NULL (a list or an object where a value was expected) is
    stored as NULL, never failing the write of everything else."""
    return value if value is None or isinstance(value, (str, int, float, bytes)) else None


# -- sessions and prompts ---------------------------------------------------------------

def ensure_session(cur: sqlite3.Cursor, session_id: str, cwd: Optional[str], transcript_path: Optional[str],
                   created_at: str, *, client: str, project: Dict[str, Any],
                   activity_at: Optional[str] = None) -> bool:
    """The SESSION row (and its PROJECT), created at the session's first activity. An
    existing row gains an absolute transcript path when it only had a relative one, and is
    open again when activity_at (the caller's latest activity, an ISO time with an offset or
    a Z) is later than its end: the session was resumed after SessionEnd, or went on after
    the capture sweep took it for ended.
    client: SESSION.client of the caller ("claude_code", "cursor", ...), always stated.
    project: the caller's PROJECT row (project_id, name, path, created_at); every client
    derives project_id with the same hash, so a folder is one project.
    True when it was created now."""
    row = cur.execute("SELECT transcript_path, ended_at FROM SESSION WHERE session_id = ?", (session_id,)).fetchone()
    if row is not None:
        if transcript_path and os.path.isabs(transcript_path) and not (row[0] and os.path.isabs(row[0])):
            cur.execute("UPDATE SESSION SET transcript_path = ? WHERE session_id = ?", (transcript_path, session_id))
        ended, active = _instant(row[1]), _instant(activity_at)
        if ended is not None and active is not None and active > ended:
            cur.execute("UPDATE SESSION SET ended_at = NULL, end_reason = NULL WHERE session_id = ?", (session_id,))
        return False
    cur.execute("INSERT OR IGNORE INTO PROJECT (project_id, name, path, created_at) VALUES (?, ?, ?, ?)",
                (project["project_id"], project["name"], project["path"], project["created_at"]))
    cur.execute("INSERT OR IGNORE INTO SESSION (session_id, project_id, cwd, transcript_path, created_at, client) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (session_id, project["project_id"], cwd, transcript_path, created_at, client))
    return True


def find_prompt_row(cur: sqlite3.Cursor, session_id: str, jsonl_prompt_id: str) -> Optional[str]:
    """The session's USER_PROMPT row bound to Claude's prompt id, the earliest if several."""
    row = cur.execute("SELECT prompt_id FROM USER_PROMPT WHERE session_id = ? AND jsonl_prompt_id = ? "
                      "ORDER BY timestamp, rowid LIMIT 1", (session_id, jsonl_prompt_id)).fetchone()
    return row[0] if row else None


def bound_in_another_session(cur: sqlite3.Cursor, session_id: str, jsonl_prompt_id: str) -> bool:
    """True when another session already owns this prompt id: the turn is copied history."""
    return cur.execute("SELECT 1 FROM USER_PROMPT WHERE jsonl_prompt_id = ? AND session_id <> ? LIMIT 1",
                       (jsonl_prompt_id, session_id)).fetchone() is not None


def insert_prompt(cur: sqlite3.Cursor, row: Dict[str, Any]) -> bool:
    """A USER_PROMPT row for a turn no hook stored. False when its id exists already."""
    cur.execute(
        "INSERT OR IGNORE INTO USER_PROMPT (prompt_id, session_id, uuid, parent_uuid, prompt, timestamp, "
        "entrypoint, client_version, git_branch, mode, jsonl_prompt_id, input_kind, command_name, link_method) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (row["prompt_id"], row["session_id"], row.get("uuid"), row.get("parent_uuid"), row["prompt"],
         row["timestamp"], row.get("entrypoint"), row.get("client_version"), row.get("git_branch"),
         row.get("mode"), row["jsonl_prompt_id"], row.get("input_kind"), row.get("command_name"),
         row.get("link_method")))
    return cur.rowcount > 0


def bind_prompt(cur: sqlite3.Cursor, prompt_id: str, jsonl_prompt_id: str, link_method: str) -> None:
    """Bind an unbound row (an old client's UserPromptSubmit) to Claude's prompt id."""
    cur.execute("UPDATE USER_PROMPT SET jsonl_prompt_id = COALESCE(jsonl_prompt_id, ?), "
                "link_method = COALESCE(link_method, ?) WHERE prompt_id = ? "
                "AND (jsonl_prompt_id IS NULL OR (link_method IS NULL AND ? IS NOT NULL))",
                (jsonl_prompt_id, link_method, prompt_id, link_method))


_PROMPT_FILL = ("uuid", "entrypoint", "client_version", "mode", "git_branch", "parent_uuid", "link_method",
                "attachments")
_PROMPT_LATEST = ("input_kind", "command_name")


def update_prompt_from_transcript(cur: sqlite3.Cursor, prompt_id: str, facts: Dict[str, Any]) -> None:
    """Fill the prompt's empty metadata from the transcript, and set its kind: the transcript
    is authoritative, the hook's kind was provisional. Runs only when it changes a value."""
    sets = [f"{c} = COALESCE({c}, ?)" for c in _PROMPT_FILL] + [f"{c} = COALESCE(?, {c})" for c in _PROMPT_LATEST]
    changed = ([f"({c} IS NULL AND ? IS NOT NULL)" for c in _PROMPT_FILL]
               + [f"(? IS NOT NULL AND ? IS NOT {c})" for c in _PROMPT_LATEST])
    values = [facts.get(c) for c in _PROMPT_FILL] + [facts.get(c) for c in _PROMPT_LATEST]
    where_values = [facts.get(c) for c in _PROMPT_FILL]
    for c in _PROMPT_LATEST:
        where_values += [facts.get(c), facts.get(c)]
    cur.execute(f"UPDATE USER_PROMPT SET {', '.join(sets)} WHERE prompt_id = ? AND ({' OR '.join(changed)})",
                values + [prompt_id] + where_values)


def set_prompt_outcome(cur: sqlite3.Cursor, prompt_id: str, outcome: str, source: str,
                       reason: Optional[str] = None, legacy_status: Optional[str] = None) -> bool:
    """Record how the turn ended. A stronger outcome replaces a weaker one (an interrupt
    beats a completion). The same outcome again only fills an empty reason, and a hook (the
    primary source) takes over a transcript-sourced one. legacy_status keeps
    USER_PROMPT.status as 0.1.51 wrote it ('tool_use' / 'request' for an interrupt).
    Writes only what changes."""
    row = cur.execute("SELECT outcome, outcome_source, outcome_reason, status FROM USER_PROMPT WHERE prompt_id = ?",
                      (prompt_id,)).fetchone()
    if row is None:
        return False
    current, current_source, current_reason, current_status = row
    if current is not None and OUTCOME_PRIORITY.get(outcome, 0) < OUTCOME_PRIORITY.get(current, 0):
        return False
    if current == outcome:
        if source == "hook":
            new_source, new_reason = "hook", reason if reason is not None else current_reason
        else:
            new_source, new_reason = current_source, current_reason if current_reason is not None else reason
    else:
        new_source, new_reason = source, reason
    if (outcome, new_source, new_reason) != (current, current_source, current_reason):
        cur.execute("UPDATE USER_PROMPT SET outcome = ?, outcome_source = ?, outcome_reason = ? WHERE prompt_id = ?",
                    (outcome, new_source, new_reason, prompt_id))
    if legacy_status and current_status is None:
        cur.execute("UPDATE USER_PROMPT SET status = ? WHERE prompt_id = ? AND status IS NULL",
                    (legacy_status, prompt_id))
    return True


# -- replies, messages, requests ----------------------------------------------------------

def insert_response_once(cur: sqlite3.Cursor, row: Dict[str, Any]) -> bool:
    """The turn's final reply, only when the prompt has no RESPONSE row yet: exactly one
    reply per prompt. True when written."""
    if not (row.get("response_text") or "").strip():
        return False
    if cur.execute("SELECT 1 FROM RESPONSE WHERE prompt_id = ? OR message_id = ? LIMIT 1",
                   (row["prompt_id"], row["message_id"])).fetchone():
        return False
    cur.execute("INSERT INTO RESPONSE (message_id, prompt_id, uuid, parent_uuid, response_text, model, timestamp) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (row["message_id"], row["prompt_id"], row.get("uuid"), row.get("parent_uuid"),
                 row["response_text"], row.get("model"), row["timestamp"]))
    return True


def replace_response(cur: sqlite3.Cursor, row: Dict[str, Any]) -> bool:
    """The prompt's reply becomes this message: for a turn that went on after an earlier Stop
    named its reply (another Stop hook made Claude Code continue it), when its next Stop names
    a later one. The new row is inserted, the prompt's IO_TOKENS row (whose message_id refers
    to RESPONSE) moves to it, then the old row is deleted, so a sync consumer sees both
    changes and the reference is valid at every step. True when it changed."""
    if not (row.get("response_text") or "").strip():
        return False
    old = cur.execute("SELECT message_id FROM RESPONSE WHERE prompt_id = ? LIMIT 1", (row["prompt_id"],)).fetchone()
    if old is None or old[0] == row["message_id"]:
        return False
    cur.execute("INSERT INTO RESPONSE (message_id, prompt_id, uuid, parent_uuid, response_text, model, timestamp) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (row["message_id"], row["prompt_id"], row.get("uuid"), row.get("parent_uuid"),
                 row["response_text"], row.get("model"), row["timestamp"]))
    cur.execute("UPDATE IO_TOKENS SET message_id = ? WHERE prompt_id = ? AND message_id = ?",
                (row["message_id"], row["prompt_id"], old[0]))
    cur.execute("DELETE FROM RESPONSE WHERE message_id = ?", (old[0],))
    return True


# Tables whose rows belong to a prompt that ran. A prompt row any of them refers to is never
# removed as a blocked prompt.
_PROMPT_CHILDREN = ("RESPONSE", "TOOL", "THINKING", "IO_TOKENS", "ASSISTANT_MESSAGE", "MODEL_REQUEST",
                    "TURN_INPUT", "AGENT_RUN", "HOOK_OBSERVATION")
BLOCKED_PROMPT_SECONDS = 60


def _instant(value: Any) -> Optional[float]:
    """Seconds since the epoch of an ISO time with an offset or a Z; None otherwise."""
    from datetime import datetime
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return stamp.timestamp() if stamp.tzinfo is not None else None


def drop_blocked_prompt(cur: sqlite3.Cursor, session_id: str, text: str, notice_time: str,
                        running_turn: Optional[str] = None) -> int:
    """Remove the prompt row our UserPromptSubmit hook stored for a prompt another hook then
    blocked (the two hooks run side by side, so ours cannot see the block): the session's row
    with exactly this text, stored within BLOCKED_PROMPT_SECONDS before Claude Code's block
    notice, that never ran (no row of _PROMPT_CHILDREN refers to it) and is not the turn that
    was running. Returns how many rows were removed."""
    notice = _instant(notice_time)
    if notice is None or not text:
        return 0
    tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    removed = 0
    for prompt_id, jsonl, stamp in cur.execute(
            "SELECT prompt_id, jsonl_prompt_id, timestamp FROM USER_PROMPT WHERE session_id = ? AND prompt = ?",
            (session_id, text)).fetchall():
        stored = _instant(stamp)
        if (jsonl and jsonl == running_turn) or stored is None or not 0 <= notice - stored <= BLOCKED_PROMPT_SECONDS:
            continue
        if any(cur.execute(f"SELECT 1 FROM {table} WHERE prompt_id = ? LIMIT 1", (prompt_id,)).fetchone()
               for table in _PROMPT_CHILDREN if table in tables):
            continue
        removed += cur.execute("DELETE FROM USER_PROMPT WHERE prompt_id = ?", (prompt_id,)).rowcount
    return removed


def stored_final_texts(cur: sqlite3.Cursor, session_id: str) -> Dict[str, str]:
    """{client turn id: its stored reply's text} for the session's turns that have one: a
    reply once named (by a Stop hook, or the transcript) stays the reply on every later read."""
    rows = cur.execute("SELECT up.jsonl_prompt_id, r.response_text FROM RESPONSE r "
                       "JOIN USER_PROMPT up ON up.prompt_id = r.prompt_id "
                       "WHERE up.session_id = ? AND up.jsonl_prompt_id IS NOT NULL", (session_id,)).fetchall()
    return {jsonl: text for jsonl, text in rows if text}


def upsert_assistant_message(cur: sqlite3.Cursor, row: Dict[str, Any]) -> None:
    _upsert(cur, "ASSISTANT_MESSAGE", ("message_id",), row, fill=("prompt_id",),
            overwrite=("seq", "role", "text", "has_tool_use"), latest=("stop_reason",))


def upsert_model_request(cur: sqlite3.Cursor, row: Dict[str, Any]) -> None:
    """One request's usage, counted once. A later read carries the same or more complete
    usage, so the token columns take the latest values."""
    _upsert(cur, "MODEL_REQUEST", ("message_id",), row,
            fill=("request_id", "prompt_id", "query_source", "requested_model", "effort"), latest=("stop_reason",),
            overwrite=("input_tokens", "output_tokens", "cache_read_tokens", "cache_creation_tokens",
                       "cache_creation_5m_tokens", "cache_creation_1h_tokens", "reasoning_tokens", "tool_use_count"))


def upsert_thinking(cur: sqlite3.Cursor, row: Dict[str, Any]) -> None:
    """One THINKING row per message: the real text when Claude Code kept it (NULL when it
    did not), and how long the thinking took."""
    row = {"signature": "", **row}
    _upsert(cur, "THINKING", ("thinking_id",), row, latest=("content", "duration_ms"))


# -- tool calls and tokens ------------------------------------------------------------------

def upsert_tool(cur: sqlite3.Cursor, row: Dict[str, Any]) -> bool:
    """A tool call keyed by its tool-use id. Inserted once under its prompt; a later read only
    adds what was missing (result, duration, agent) or a better status. Never moves it to
    another prompt. True when inserted now."""
    exists = cur.execute("SELECT 1 FROM TOOL WHERE tool_id = ?", (row["tool_id"],)).fetchone() is not None
    _upsert(cur, "TOOL", ("tool_id",), row, fill=("output_json", "duration_ms", "agent_id", "denial_kind"),
            latest=("status",))
    return not exists


_TOKEN_COLUMNS = ("input_tokens", "cache_creation_tokens", "cache_read_tokens", "output_tokens")


def upsert_tool_tokens(cur: sqlite3.Cursor, tool_id: str, message_id: Optional[str], tokens: Dict[str, int]) -> None:
    """The tool call's token row. The usage of a model request is on the row of its first
    call only (0 on its other calls), so a sum over TOOL_TOKENS counts each request once.
    An existing row for the call (any id, e.g. one 0.1.51 wrote) is corrected in place, and
    only when a value differs."""
    want = tuple(int(tokens.get(c, 0) or 0) for c in _TOKEN_COLUMNS)
    existing = cur.execute(f"SELECT id, {', '.join(_TOKEN_COLUMNS)}, message_id FROM TOOL_TOKENS "
                           "WHERE tool_id = ? ORDER BY rowid LIMIT 1", (tool_id,)).fetchone()
    if existing is None:
        cur.execute(f"INSERT OR IGNORE INTO TOOL_TOKENS (id, tool_id, {', '.join(_TOKEN_COLUMNS)}, message_id) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)", (f"{tool_id}_tokens", tool_id) + want + (message_id,))
        return
    new_message = existing[5] if existing[5] is not None else message_id
    if tuple(existing[1:5]) != want or new_message != existing[5]:
        cur.execute(f"UPDATE TOOL_TOKENS SET {', '.join(c + ' = ?' for c in _TOKEN_COLUMNS)}, message_id = ? "
                    "WHERE id = ?", want + (new_message, existing[0]))


def refresh_io_tokens(cur: sqlite3.Cursor, prompt_id: str) -> bool:
    """The prompt's IO_TOKENS row (one per prompt, as before) = the usage of the model requests
    linked to the prompt that called no tool, main conversation and agents together, summed
    from MODEL_REQUEST, so a request read in a later run (a background agent) is added once.
    Linked to the prompt's RESPONSE when there is one. Writes only what changes. True when
    the prompt has such requests."""
    sums = cur.execute(
        "SELECT COUNT(*), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(cache_creation_tokens), 0), "
        "COALESCE(SUM(cache_read_tokens), 0), COALESCE(SUM(output_tokens), 0) FROM MODEL_REQUEST "
        "WHERE prompt_id = ? AND tool_use_count = 0", (prompt_id,)).fetchone()
    if not sums or sums[0] == 0:
        # None now; an earlier read may have counted one that later turned out to call a tool
        # (its first record was written before its tool call): give that usage back.
        cur.execute("UPDATE IO_TOKENS SET input_tokens = 0, cache_creation_tokens = 0, cache_read_tokens = 0, "
                    "output_tokens = 0 WHERE prompt_id = ? AND (input_tokens != 0 OR cache_creation_tokens != 0 "
                    "OR cache_read_tokens != 0 OR output_tokens != 0)", (prompt_id,))
        return False
    want = tuple(sums[1:5])
    response = cur.execute("SELECT message_id FROM RESPONSE WHERE prompt_id = ? LIMIT 1", (prompt_id,)).fetchone()
    message_id = response[0] if response else None
    existing = cur.execute(f"SELECT id, {', '.join(_TOKEN_COLUMNS)}, message_id FROM IO_TOKENS "
                           "WHERE prompt_id = ? ORDER BY rowid LIMIT 1", (prompt_id,)).fetchone()
    if existing is None:
        cur.execute(f"INSERT OR IGNORE INTO IO_TOKENS (id, prompt_id, message_id, token_type, {', '.join(_TOKEN_COLUMNS)}) "
                    "VALUES (?, ?, ?, 'io', ?, ?, ?, ?)", (f"{prompt_id}_io_tokens", prompt_id, message_id) + want)
        return True
    new_message = existing[5] if existing[5] is not None else message_id
    if tuple(existing[1:5]) != want or new_message != existing[5]:
        cur.execute(f"UPDATE IO_TOKENS SET {', '.join(c + ' = ?' for c in _TOKEN_COLUMNS)}, message_id = ? "
                    "WHERE id = ?", want + (new_message, existing[0]))
    return True


# -- agents ---------------------------------------------------------------------------------

_AGENT_FILL = ("agent_type", "is_built_in", "description", "parent_tool_use_id", "parent_agent_id", "spawn_depth",
               "launch_prompt_id", "launch_jsonl_prompt_id", "request_shape", "is_fork", "workflow_id",
               "workflow_phase", "requested_model", "started_at", "link_method", "prompt")
_AGENT_LATEST = ("status", "reported_total_tokens", "reported_duration_ms", "reported_tool_count", "ended_at", "model")


def upsert_agent(cur: sqlite3.Cursor, row: Dict[str, Any]) -> None:
    """An agent: facts fill once; status, end and the reported totals take the latest read."""
    _upsert(cur, "AGENT", ("agent_id",), row, fill=_AGENT_FILL, latest=_AGENT_LATEST)


def upsert_agent_run(cur: sqlite3.Cursor, row: Dict[str, Any]) -> None:
    _upsert(cur, "AGENT_RUN", ("agent_id", "jsonl_prompt_id"), row, fill=("prompt_id", "started_at"),
            latest=("run_index", "status", "ended_at", "tool_count", "request_count", "input_tokens",
                    "output_tokens", "cache_read_tokens", "cache_creation_tokens", "reasoning_tokens", "final_text"))


# -- inputs, events, hook runs --------------------------------------------------------------

def upsert_turn_input(cur: sqlite3.Cursor, row: Dict[str, Any]) -> None:
    """An input that joined a running turn. The hook and the transcript compute the same id
    for the same message; seen by both, its source becomes 'both'."""
    existing = cur.execute("SELECT source FROM TURN_INPUT WHERE input_id = ?", (row["input_id"],)).fetchone()
    row = dict(row)
    if existing is not None and existing[0] and row.get("source") and existing[0] != row["source"]:
        row["source"] = "both"
    _upsert(cur, "TURN_INPUT", ("input_id",), row, fill=("prompt_id", "delivery_id", "timestamp"), latest=("source",))


def insert_session_event(cur: sqlite3.Cursor, row: Dict[str, Any]) -> None:
    cur.execute("INSERT OR IGNORE INTO SESSION_EVENT (event_id, session_id, event_type, name, jsonl_prompt_id, "
                "details_json, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (row["event_id"], row["session_id"], row["event_type"], row.get("name"), row.get("jsonl_prompt_id"),
                 json.dumps(row.get("details") or {}, separators=(",", ":"), default=str), row.get("timestamp")))


def insert_hook_run(cur: sqlite3.Cursor, row: Dict[str, Any]) -> None:
    cur.execute("INSERT OR IGNORE INTO HOOK_RUN (run_id, session_id, hook_event, hook_command, outcome, duration_ms, "
                "timestamp) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (row["run_id"], row["session_id"], row.get("hook_event"), row["hook_command"], row["outcome"],
                 row.get("duration_ms"), row.get("timestamp")))


def upsert_session_cost(cur: sqlite3.Cursor, row: Dict[str, Any]) -> None:
    """Claude Code's own cost record for one process of the session. The process rewrites it
    with growing totals, so the latest values read replace the stored ones."""
    values = {k: row.get(k) for k in ("session_id", "process_started_at", "total_cost_usd", "has_unknown_model_cost",
                                      "wall_duration_ms", "api_duration_ms", "api_duration_without_retries_ms",
                                      "tool_duration_ms", "lines_added", "lines_removed", "updated_at")}
    values["cost_by_model_json"] = json.dumps(row.get("cost_by_model") or {}, separators=(",", ":"))
    _upsert(cur, "SESSION_COST", ("session_id", "process_started_at"), values,
            overwrite=("total_cost_usd", "has_unknown_model_cost", "wall_duration_ms", "api_duration_ms",
                       "api_duration_without_retries_ms", "tool_duration_ms", "lines_added", "lines_removed",
                       "cost_by_model_json"), stamp=("updated_at",))
