"""
Facts about a tool call that only a hook knows, written onto its TOOL row by tool_use_id.

The client measures how long a tool call ran and hands it to its after-tool hook (Claude Code:
PostToolUse / PostToolUseFailure `duration_ms`). The transcript only has the time of the call
and of its result, a span that also holds every hook that ran around the call (ours included)
and the permission prompt, so it overstates the run. The hook's number replaces it.

The hook does not write the database (it is on the tool-call path): put_timing() puts a
`tool_timing` item in the outbox (src/common/outbox.py) and the next drain writes it with
write_timing(). The TOOL row usually exists by then (the drain follows the transcript read);
when it does not yet, the item waits (outbox.Later) without holding up the others. A later
transcript read never overwrites the value (capture_writers.upsert_tool only fills an empty
duration). Client-neutral: any client's adapter puts {"tool_use_id", "duration_ms"} items.

Importing this module and put_timing() use nothing but `os` and `time` (through the outbox):
the after-tool hook runs them on every tool call.
"""

from src.common import outbox

KIND = "tool_timing"

# Tool-use ids made only of these are written into the item as they are (no escaping needed),
# so the usual put needs no JSON encoder.
_PLAIN_ID = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")


def put_timing(tool_use_id, duration_ms) -> bool:
    """Queue a measured run time for the drain. False (nothing queued) for an unusable item."""
    if not (isinstance(tool_use_id, str) and tool_use_id) or isinstance(duration_ms, bool):
        return False
    if not isinstance(duration_ms, (int, float)) or not 0 <= duration_ms < 2 ** 53:
        return False
    duration = int(round(duration_ms))
    encoded = tool_use_id.encode("utf-8", "replace")
    if set(encoded) <= _PLAIN_ID:
        return outbox.put_bytes(KIND, b'{"tool_use_id":"%s","duration_ms":%d}' % (encoded, duration))
    return outbox.put(KIND, {"tool_use_id": tool_use_id, "duration_ms": duration})


@outbox.handler(KIND)
def write_timing(conn, item: dict) -> None:
    """Set the measured run time on the call's TOOL row; outbox.Later when the row is not
    stored yet. Writes only when the value changes."""
    cur = conn.cursor()
    tool_use_id, duration = item.get("tool_use_id"), item.get("duration_ms")
    if not isinstance(tool_use_id, str) or not isinstance(duration, int) or isinstance(duration, bool):
        return                                    # unusable: dropped
    found = cur.execute("SELECT duration_ms FROM TOOL WHERE tool_id = ?", (tool_use_id,)).fetchone()
    if found is None:
        raise outbox.Later(tool_use_id)
    if found[0] != duration:
        cur.execute("UPDATE TOOL SET duration_ms = ? WHERE tool_id = ?", (duration, tool_use_id))
