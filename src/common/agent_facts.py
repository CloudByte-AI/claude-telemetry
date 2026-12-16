"""
How a subagent's run ended, as the client's agent-stop hook reports it, on its AGENT_RUN row.

The client tells an agent-stop hook (Claude Code: SubagentStop) that an agent finished its work
for a turn, with the text of its final message. The transcript alone can say "running" for a
background agent long after it finished, and can name a narration line as the final text when
the agent's file lags. The hook's word is taken as fact:

    put_agent_stop(...)      the hook queues {session_id, agent_id, jsonl_prompt_id, final_text,
                             agent_transcript_path, stopped_at} in the outbox (src/common/outbox.py)
    write_agent_stop(...)    the drain sets the run completed, its final text, and fills an empty
                             end time; end_source = 'hook'. The AGENT row follows its latest run.
                             A run not stored yet waits (outbox.Later); one whose agent file does
                             not exist is dropped (the client keeps no transcript for it, e.g. a
                             conversation compaction), so it never waits for nothing.
    hook_ended_runs(...)     every transcript read passes these facts (stored, and still waiting
                             in the outbox) to the parser, so a read never puts "running" or
                             another final text back, and the turn's own read already knows.

The end time stays the transcript's (the time of the agent's last record); the hook's time,
taken after the hook process started, only fills an empty one. Client-neutral: any client's
adapter puts these items.
"""

import os
from typing import Any, Dict, Optional, Tuple

from src.common import outbox

KIND = "agent_stop"
HOOK = "hook"


def put_agent_stop(session_id: Any, agent_id: Any, jsonl_prompt_id: Any, final_text: Any,
                   agent_transcript_path: Any, stopped_at: str) -> bool:
    """Queue an agent's end of run for the drain. False (nothing queued) without its keys."""
    if not all(isinstance(v, str) and v for v in (session_id, agent_id, jsonl_prompt_id)):
        return False
    return outbox.put(KIND, {
        "session_id": session_id, "agent_id": agent_id, "jsonl_prompt_id": jsonl_prompt_id,
        "final_text": final_text if isinstance(final_text, str) and final_text.strip() else None,
        "agent_transcript_path": agent_transcript_path if isinstance(agent_transcript_path, str) else None,
        "stopped_at": stopped_at})


@outbox.handler(KIND)
def write_agent_stop(conn, item: Dict[str, Any]) -> None:
    """Set the run completed with the hook's final text (outbox.Later while the run is not
    stored). Writes only what changes."""
    cur = conn.cursor()
    agent_id, jsonl_prompt_id = item.get("agent_id"), item.get("jsonl_prompt_id")
    if not isinstance(agent_id, str) or not isinstance(jsonl_prompt_id, str):
        return                                        # unusable: dropped
    final_text = item.get("final_text") if isinstance(item.get("final_text"), str) else None
    stopped_at = item.get("stopped_at") if isinstance(item.get("stopped_at"), str) else None
    row = cur.execute("SELECT status, ended_at, final_text, end_source FROM AGENT_RUN "
                      "WHERE agent_id = ? AND jsonl_prompt_id = ?", (agent_id, jsonl_prompt_id)).fetchone()
    if row is None:
        path = item.get("agent_transcript_path")
        if isinstance(path, str) and path and not os.path.exists(path):
            return                                    # no transcript, so no run will ever be stored
        raise outbox.Later(agent_id)
    status, ended_at, stored_text, end_source = row
    new = ("completed", ended_at or stopped_at, final_text if final_text is not None else stored_text, HOOK)
    if new != (status, ended_at, stored_text, end_source):
        cur.execute("UPDATE AGENT_RUN SET status = ?, ended_at = ?, final_text = ?, end_source = ? "
                    "WHERE agent_id = ? AND jsonl_prompt_id = ?", (*new, agent_id, jsonl_prompt_id))
    latest = cur.execute("SELECT jsonl_prompt_id, status, ended_at FROM AGENT_RUN WHERE agent_id = ? "
                         "ORDER BY started_at DESC, run_index DESC LIMIT 1", (agent_id,)).fetchone()
    if latest is not None and latest[0] == jsonl_prompt_id:
        cur.execute("UPDATE AGENT SET status = ?, ended_at = ? WHERE agent_id = ? "
                    "AND (status IS NOT ? OR ended_at IS NOT ?)", (latest[1], latest[2], agent_id, latest[1], latest[2]))


def hook_ended_runs(cur, session_id: str) -> Dict[Tuple[str, str], Optional[str]]:
    """{(agent_id, jsonl_prompt_id): the hook's final text (None: it had none)} for the
    session's runs an agent-stop hook ended: those stored, then those still waiting in the
    outbox (a foreground agent stops before its turn's read stores the run), newest last.
    Never raises."""
    stops: Dict[Tuple[str, str], Optional[str]] = {}
    try:
        rows = cur.execute("SELECT agent_id, jsonl_prompt_id, final_text FROM AGENT_RUN "
                           "WHERE session_id = ? AND end_source = ?", (session_id, HOOK)).fetchall()
        stops.update(((agent_id, jsonl_prompt_id), text) for agent_id, jsonl_prompt_id, text in rows)
    except Exception:
        pass                                          # an older database: no column yet
    try:
        import json
        directory = outbox.outbox_dir(KIND)
        for path in sorted(p for p in directory.iterdir() if p.suffix == outbox.ITEM_SUFFIX):
            try:
                item = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(item, dict) and item.get("session_id") == session_id and \
                    isinstance(item.get("agent_id"), str) and isinstance(item.get("jsonl_prompt_id"), str):
                key = (item["agent_id"], item["jsonl_prompt_id"])
                text = item.get("final_text") if isinstance(item.get("final_text"), str) else None
                stops[key] = text if text is not None else stops.get(key)
    except OSError:
        pass                                          # no outbox folder yet
    return stops
