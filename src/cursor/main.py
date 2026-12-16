"""
Cursor Entry Point

Dispatches Cursor hook invocations to their handlers. This mirrors the
dispatch style of src/main.py (the Claude Code entrypoint) for familiarity,
but is a fully independent file - the Cursor and Claude adapters are being
built and wired up one hook at a time, in isolation from each other.

Invoked as: uv run --directory <plugin_root> -m src.cursor.main <command>
See hooks/cursor/hooks.json for which commands are currently wired to a hook.
"""

import json
import sys
from pathlib import Path

# Add src directory to path for imports, matching src/main.py's convention.
src_path = Path(__file__).parent.parent
sys.path.insert(0, str(src_path))

from src.common.install_owner import CURSOR, foreign_owner, stand_down_notice
from src.common.logging import get_logger


logger = get_logger(__name__)

# What a hook prints when it has nothing to say (see stand_down).
# beforeSubmitPrompt must say `continue`; every other hook takes `{}`.
NEUTRAL_OUTPUT = {"before_submit_prompt": {"continue": True}}

# Every command dispatched below reads the DB path via
# src.common.paths.get_db_path(), so each handler just calls the plain
# DatabaseWriter() default - same as Claude's handlers do - and lands in the
# shared ~/.cloudbyte/data/cloudbyte.db. Cursor and Claude Code rows are
# distinguished by SESSION.client, which is what that column is for.


def session_start() -> None:
    """sessionStart hook - creates PROJECT + SESSION records."""
    from src.cursor.handlers.session_start import handle_session_start
    handle_session_start()


def before_submit_prompt() -> None:
    """beforeSubmitPrompt hook - writes USER_PROMPT, backfills SESSION fields."""
    from src.cursor.handlers.before_submit_prompt import handle_before_submit_prompt
    handle_before_submit_prompt()


def stop() -> None:
    """stop hook - discovery mode, logs the raw payload only."""
    from src.cursor.handlers.stop import handle_stop
    handle_stop()


def after_agent_response() -> None:
    """afterAgentResponse hook - writes RESPONSE + IO_TOKENS."""
    from src.cursor.handlers.after_agent_response import handle_after_agent_response
    handle_after_agent_response()


def _capture_edit_evidence(failed: bool) -> None:
    """
    Edit evidence (src/capture/cursor.py) from this post-tool call, before the TOOL row is
    written. Reads stdin once and puts the same bytes back for the handler, which reads it
    again. Never raises, never prints. Runs after stand_down: only Cursor's own install.
    """
    try:
        raw = sys.stdin.buffer.read()
    except Exception:
        return
    try:
        from src.capture.cursor import capture_after
        capture_after(raw, failed=failed)
    except Exception:
        pass
    import io
    sys.stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8")


def post_tool_use() -> None:
    """postToolUse hook - records edit evidence, then writes TOOL."""
    _capture_edit_evidence(failed=False)
    from src.cursor.handlers.post_tool_use import handle_post_tool_use
    handle_post_tool_use()


def post_tool_use_failure() -> None:
    """postToolUseFailure hook - records edit evidence (a failed shell command can still have
    changed files), then writes TOOL for a failed, timed-out or denied call."""
    _capture_edit_evidence(failed=True)
    from src.cursor.handlers.post_tool_use_failure import handle_post_tool_use_failure
    handle_post_tool_use_failure()


def after_agent_thought() -> None:
    """afterAgentThought hook - writes THINKING."""
    from src.cursor.handlers.after_agent_thought import handle_after_agent_thought
    handle_after_agent_thought()


def session_end() -> None:
    """sessionEnd hook - writes SESSION.ended_at/end_reason/final_status."""
    from src.cursor.handlers.session_end import handle_session_end
    handle_session_end()


def after_mcp_execution() -> None:
    """afterMCPExecution hook - writes HOOK_OBSERVATION for record_observation calls."""
    from src.cursor.handlers.after_mcp_execution import handle_after_mcp_execution
    handle_after_mcp_execution()


# NOTE: the four guardrails hooks are not dispatched from here. They fire on
# every governed tool call, so they run from the lighter src/hook_entry.py.


# Post-tool hooks whose input can taint the conversation (src/provguard/).
_TAINTING_HOOKS = ("post_tool_use", "post_tool_use_failure")


def _stand_down_taint(raw: bytes, failed: bool) -> None:
    """
    The injection defence's taint, from a copy that stands down. The Cursor
    gate still decides in such a copy (src/hook_entry.py), so the taint it
    reads must be kept here too; events and the warning are left to Cursor's
    own install. Never raises, never prints.
    """
    try:
        from src.provguard.fastpath import pending_waits
        if pending_waits():
            from src.provguard import pending
            pending.settle_raw(raw, failed)
    except Exception:
        pass
    try:
        from src.provguard import fastpath
        payload = fastpath._parse(raw)
        if not fastpath.cursor_payload_may_taint(payload):
            return
        from src.provguard.post_tool import handle_cursor
        handle_cursor(payload, failed=failed, record=False)
    except Exception:
        pass


def stand_down(command: str) -> bool:
    """
    True when this copy is another client's install (Cursor also runs our
    Cursor hooks from the Claude Code install), after answering neutrally.

    Cursor's own install records the hook, so this copy only drains stdin,
    prints the neutral answer and leaves a line in Cursor's hook log.
    """
    owner = foreign_owner(CURSOR)
    if owner is None:
        return False
    try:
        raw = sys.stdin.buffer.read()     # a writer blocked on a full pipe must not wait on us
    except Exception:
        raw = b""
    if command in _TAINTING_HOOKS:
        _stand_down_taint(raw, failed=command == "post_tool_use_failure")
    print(stand_down_notice(owner, CURSOR), file=sys.stderr)
    print(json.dumps(NEUTRAL_OUTPUT.get(command, {})))
    return True


def main() -> None:
    handlers = {
        "session_start": session_start,
        "before_submit_prompt": before_submit_prompt,
        "stop": stop,
        "after_agent_response": after_agent_response,
        "post_tool_use": post_tool_use,
        "post_tool_use_failure": post_tool_use_failure,
        "after_agent_thought": after_agent_thought,
        "session_end": session_end,
        "after_mcp_execution": after_mcp_execution,
    }

    if len(sys.argv) < 2:
        print("Usage: python -m src.cursor.main <command>")
        print(f"Commands: {', '.join(handlers.keys())}")
        sys.exit(1)

    command = sys.argv[1]

    handler = handlers.get(command)
    if handler is None:
        print(f"Unknown command: {command}")
        print(f"Available commands: {', '.join(handlers.keys())}")
        sys.exit(1)

    if stand_down(command):
        return

    try:
        handler()
    except KeyboardInterrupt:
        logger.info("Interrupted by user")
        sys.exit(130)
    except Exception as e:
        logger.error(f"Command '{command}' failed: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
