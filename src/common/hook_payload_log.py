"""
Hook payload envelopes and field fingerprints.

record() keeps what a hook received, as an envelope: its structure, field names, numbers and
flags, and the text of known metadata fields (METADATA_KEYS: ids, names, enum-like values,
paths), verbatim. Every other text value, and every content field as a whole (CONTENT_KEYS:
the prompt, tool input and output, assistant text), is replaced by {"sha256": ..., "length":
...}. Default-deny: a text field a client adds later is hashed until it is listed here, so
the store never holds a prompt, a command line or any other free text, and a parsing bug or a
new field can still be checked from the envelope for RETENTION_DAYS.

Every envelope and every transcript record type also leaves a fingerprint: the set of field
names it carried, per source and event (CAPTURE_FINGERPRINT). A field name never seen before
for that event is logged once, so a client update that adds a field shows up at once, and the
stored sets show which fields a client version stopped sending.

Client-neutral: the caller names the source ("<client>_hook", "<client>_transcript", e.g.
"claude_hook") and the client version; nothing here knows a client.

Not used on the PreToolUse / PostToolUse hot path. A write that fails (the database locked)
puts the envelope in the outbox (src/common/outbox.py) instead of losing it. Never raises.
"""

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

from src.common import outbox
from src.common.logging import get_logger

logger = get_logger(__name__)

CONTENT_KEYS = frozenset({"prompt", "tool_input", "tool_response", "last_assistant_message", "message", "content",
                          "agent_message", "output", "stdout", "stderr", "result", "summary", "text"})
# Text kept verbatim, wherever it appears: identifiers, names and enum-like values of the hook
# payloads (session_id, background_tasks[].status, effort.level, ...), and local paths.
METADATA_KEYS = frozenset({
    "session_id", "prompt_id", "tool_use_id", "agent_id", "agent_type", "turn_id", "message_id", "task_id", "id",
    "hook_event_name", "permission_mode", "level", "model", "source", "reason", "via", "trigger", "type", "status",
    "tool_name", "command_name", "command_source", "invoked_by", "expansion_type", "server", "tool",
    "transcript_path", "agent_transcript_path", "cwd",
})
# Text kept only when it is a code, not a sentence (StopFailure's error: model_not_found).
_CODE_KEYS = frozenset({"error"})
_CODE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
LONG_TEXT = 512
MAX_ENVELOPE_CHARS = 16384
RETENTION_DAYS = 30


def _digest(value: Any) -> Dict[str, Any]:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    return {"sha256": hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest(), "length": len(text)}


def envelope(payload: Any, long_text: int = LONG_TEXT, key: Optional[str] = None) -> Any:
    """The payload with every content field (CONTENT_KEYS) and every text value that is not
    known metadata (METADATA_KEYS, a code under _CODE_KEYS, at most long_text characters)
    replaced by its hash and length. key: the field the value sits under."""
    if isinstance(payload, dict):
        return {k: (_digest(v) if k in CONTENT_KEYS and v not in (None, "", {}, []) else envelope(v, long_text, k))
                for k, v in payload.items()}
    if isinstance(payload, list):
        return [envelope(v, long_text, key) for v in payload]
    if isinstance(payload, str) and payload:
        kept = (key in METADATA_KEYS and len(payload) <= long_text) or (key in _CODE_KEYS and _CODE.match(payload))
        return payload if kept else _digest(payload)
    return payload


def field_names(payload: Any) -> List[str]:
    """The field names a payload carries: its own, and one level into object fields that are
    not content ("effort.level"). Values never count."""
    if not isinstance(payload, dict):
        return []
    names = []
    for key, value in payload.items():
        names.append(key)
        if isinstance(value, dict) and key not in CONTENT_KEYS:
            names.extend(f"{key}.{sub}" for sub in value)
    return sorted(set(names))


def note_fields(cur, source: str, event_name: str, names: Iterable[str], client_version: Optional[str]) -> List[str]:
    """Count one sighting of this set of field names; return (and log once) the names this
    source and event never carried before."""
    names = sorted(set(names))
    if not names:
        return []
    signature = hashlib.sha256(",".join(names).encode("utf-8")).hexdigest()[:16]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    known = cur.execute("SELECT 1 FROM CAPTURE_FINGERPRINT WHERE source = ? AND event_name = ? AND signature = ?",
                        (source, event_name, signature)).fetchone()
    if known:
        cur.execute("UPDATE CAPTURE_FINGERPRINT SET last_seen = ?, seen_count = seen_count + 1, "
                    "client_version = COALESCE(?, client_version) WHERE source = ? AND event_name = ? AND signature = ?",
                    (now, client_version, source, event_name, signature))
        return []
    seen = set()
    for (keys_json,) in cur.execute("SELECT keys_json FROM CAPTURE_FINGERPRINT WHERE source = ? AND event_name = ?",
                                    (source, event_name)).fetchall():
        try:
            seen.update(json.loads(keys_json))
        except ValueError:
            pass
    cur.execute("INSERT OR IGNORE INTO CAPTURE_FINGERPRINT (source, event_name, signature, keys_json, client_version, "
                "first_seen, last_seen, seen_count) VALUES (?, ?, ?, ?, ?, ?, ?, 1)",
                (source, event_name, signature, json.dumps(names), client_version, now, now))
    new = [n for n in names if n not in seen] if seen else []
    if new:
        logger.info(f"New fields in {source} {event_name} (client {client_version or '?'}): {', '.join(new)}")
    return new


def _row(event_name: str, payload: Dict[str, Any], source: str, client_version: Optional[str]) -> Dict[str, Any]:
    body = json.dumps(envelope(payload), sort_keys=True, separators=(",", ":"), default=str)
    if len(body) > MAX_ENVELOPE_CHARS:
        body = json.dumps(envelope(payload, long_text=64), sort_keys=True, separators=(",", ":"), default=str)
    if len(body) > MAX_ENVELOPE_CHARS:
        body = json.dumps({"truncated": True, "fields": field_names(payload)}, separators=(",", ":"))
    prompt_id = payload.get("prompt_id")
    # The id is the envelope's own hash: the same hook call recorded twice (a second copy of the
    # plugin on this database, an outbox retry) is one row, counted once.
    event_id = hashlib.sha256(f"{source}|{event_name}|{body}".encode("utf-8")).hexdigest()[:32]
    return {
        "event_id": event_id, "source": source, "event_name": event_name,
        "session_id": payload.get("session_id") if isinstance(payload.get("session_id"), str) else None,
        "jsonl_prompt_id": prompt_id if isinstance(prompt_id, str) else None,
        "client_version": client_version, "envelope_json": body,
        "received_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "field_names": field_names(payload),
    }


def _write(cur, row: Dict[str, Any]) -> None:
    cur.execute("INSERT OR IGNORE INTO HOOK_PAYLOAD (event_id, source, event_name, session_id, jsonl_prompt_id, "
                "client_version, envelope_json, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (row["event_id"], row["source"], row["event_name"], row["session_id"], row["jsonl_prompt_id"],
                 row["client_version"], row["envelope_json"], row["received_at"]))
    if cur.rowcount > 0:                 # a sighting is counted once, with its row
        note_fields(cur, row["source"], row["event_name"], row.get("field_names") or [], row["client_version"])


def record(event_name: Optional[str], payload: Any, *, source: str, client_version: Optional[str] = None,
           conn=None) -> bool:
    """Keep a hook payload's envelope and its fingerprint, under `source` (the client's hook,
    e.g. "claude_hook") and the client version that sent it. True when written now; a failed
    write waits in the outbox. Never raises."""
    if not isinstance(payload, dict):
        return False
    event_name = event_name or payload.get("hook_event_name") or "unknown"
    try:
        row = _row(event_name, payload, source, client_version)
    except Exception as e:
        logger.debug(f"Hook payload not kept: {e}")
        return False
    try:
        if conn is None:
            from src.db.manager import get_db_connection
            conn = get_db_connection()
        _write(conn.cursor(), row)
        conn.commit()
        return True
    except Exception as e:
        logger.debug(f"Hook payload write failed, kept in the outbox: {e}")
        try:
            conn.rollback()
        except Exception:
            pass
        outbox.put("hook_payload", row)
        return False


@outbox.handler("hook_payload")
def _write_waiting(conn, row: Dict[str, Any]) -> None:
    _write(conn.cursor(), row)


def purge(conn, days: int = RETENTION_DAYS) -> int:
    """Delete envelopes and hook timings older than the retention. Returns rows deleted."""
    from src.common.time_utils import to_ist
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    deleted = conn.execute("DELETE FROM HOOK_PAYLOAD WHERE received_at < ?",
                           (cutoff.strftime("%Y-%m-%dT%H:%M:%SZ"),)).rowcount
    deleted += conn.execute("DELETE FROM HOOK_RUN WHERE timestamp < ?", (to_ist(cutoff),)).rowcount
    conn.commit()
    return deleted
