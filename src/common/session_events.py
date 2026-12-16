"""
Session events only a hook sees, written through the outbox.

A SESSION_EVENT row is something that happens in a session but is not a turn. Most come from
the transcript; some exist only in a hook's payload (a skill's injected shell command: the
transcript names no tool call for it). The hook builds the row with its own key, puts it here,
and drains: a locked or unreadable database keeps it waiting instead of losing it. Writing it
again changes nothing (INSERT OR IGNORE on event_id). Client-neutral: any client's adapter
puts rows {event_id, session_id, event_type, name, jsonl_prompt_id, details, timestamp}.
"""

from src.common import outbox

KIND = "session_event"


def put_event(row: dict) -> bool:
    """Queue a SESSION_EVENT row for the drain. False (nothing queued) without its keys."""
    if not all(isinstance(row.get(k), str) and row.get(k) for k in ("event_id", "session_id", "event_type")):
        return False
    return outbox.put(KIND, row)


@outbox.handler(KIND)
def write_event(conn, item: dict) -> None:
    """Insert the row once; an unusable item is dropped."""
    if not all(isinstance(item.get(k), str) and item.get(k) for k in ("event_id", "session_id", "event_type")):
        return
    if item.get("details") is not None and not isinstance(item.get("details"), dict):
        return
    from src.db.capture_writers import insert_session_event
    insert_session_event(conn.cursor(), item)
