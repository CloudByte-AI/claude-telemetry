"""
Claude Code PreSkillShellCommand: a shell command a skill or command injects while it loads.

PreToolUse never fires for these commands and the transcript names no tool call for them, so
this hook is their only record. It records, never decides: registered async in its own hooks
file (hooks/skill-shell-hooks.json), so it can neither block the command nor make the user
wait, and a release without this event loses only this file.

One SESSION_EVENT per command (event_type `skill_shell_command`, name = the skill or command),
keyed by the command's own `tool_use_id`, so a second plugin copy or a retry stores it once.
The command text is kept with its secrets masked (src/common/secret_mask.py), capped at
MAX_COMMAND_CHARS, with the SHA-256 and length of the original; when masking cannot run, the
text is left out. Written through the outbox (src/common/session_events.py). Never raises.
"""

from __future__ import annotations

import hashlib
import uuid

EVENT_TYPE = "skill_shell_command"
MAX_COMMAND_CHARS = 2000


def event_row(payload: dict, now: str) -> dict | None:
    """The SESSION_EVENT row of one PreSkillShellCommand payload, or None without a session."""
    session_id = payload.get("session_id")
    if not isinstance(session_id, str) or not session_id:
        return None
    tool_use_id = payload.get("tool_use_id") if isinstance(payload.get("tool_use_id"), str) else None
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    command = tool_input.get("command") if isinstance(tool_input.get("command"), str) else ""
    key = f"{EVENT_TYPE}|{session_id}|{tool_use_id}" if tool_use_id else f"{EVENT_TYPE}|{uuid.uuid4()}"
    shown = None
    if command:
        try:
            from src.common.secret_mask import mask_secrets
            shown = mask_secrets(command)[:MAX_COMMAND_CHARS]
        except Exception:
            shown = None
    prompt_id = payload.get("prompt_id")
    return {
        "event_id": hashlib.sha256(key.encode("utf-8")).hexdigest()[:32],
        "session_id": session_id,
        "event_type": EVENT_TYPE,
        "name": payload.get("command_name") if isinstance(payload.get("command_name"), str) else None,
        "jsonl_prompt_id": prompt_id if isinstance(prompt_id, str) and prompt_id else None,
        "details": {
            "tool_use_id": tool_use_id,
            "tool_name": payload.get("tool_name"),
            "command": shown,
            "command_sha256": hashlib.sha256(command.encode("utf-8")).hexdigest() if command else None,
            "command_chars": len(command),
            "command_source": payload.get("command_source"),
            "invoked_by": payload.get("invoked_by"),
        },
        "timestamp": now,
    }


def handle_skill_shell_command(payload: dict) -> bool:
    """Queue the command's event and drain the outbox. True when the event was queued."""
    try:
        from src.common.session_events import put_event
        from src.common.time_utils import get_now_ist_iso
        row = event_row(payload, get_now_ist_iso()) if isinstance(payload, dict) else None
        if row is None:
            return False
        queued = put_event(row)
        from src.common import outbox
        outbox.drain()
        return queued
    except Exception:
        return False
