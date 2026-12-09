"""
CloudByte Main Entry Point

Handles all Claude Code hooks:
- Setup: Initialize database and directories
- SessionStart: Start a new session
- UserPromptSubmit: Log user prompts
- Stop: Process all session data (responses, tools, tokens) and cleanup
- SessionEnd: Log session end event
"""

import os
import sys
from src.common.time_utils import get_now_ist_iso
from pathlib import Path

# Add src directory to path for imports
src_path = Path(__file__).parent
sys.path.insert(0, str(src_path))

from src.common.logging import get_logger, setup_logging
from src.common.paths import (
    get_cloudbyte_dir,
    get_data_dir,
    get_logs_dir,
    get_claude_logs_dir,
    get_db_path,
    ensure_directories,
    get_config_file,
)
from src.db.manager import DatabaseManager, get_db_manager
from src.db.schema import initialize_database_with_manager, DatabaseSchema
from src.common.file_io import read_json, write_json

# Import handlers
from src.handlers.session_start import handle_session_start, _ensure_mcp_permission
from src.handlers.user_prompt import handle_user_prompt
from src.handlers.session_end import handle_session_end
import json as _json

# Initialize logger
logger = get_logger(__name__)


def _plugin_version() -> str:
    """
    Read the plugin version from .claude-plugin/plugin.json.

    Sourced from the manifest rather than hardcoded because the two drifted before:
    the default config said 0.1.36 while plugin.json said 0.1.42. One source of
    truth means a version bump only has to happen in one place.
    """
    try:
        manifest = Path(__file__).parent.parent / ".claude-plugin" / "plugin.json"
        return _json.loads(manifest.read_text(encoding="utf-8")).get("version", "unknown")
    except Exception:
        return "unknown"


def setup() -> None:
    """
    Setup hook - Initialize database and directories.
    Called when Claude Code starts with the plugin.
    """
    setup_logging(log_to_file=True, log_to_console=True, log_dir=get_claude_logs_dir())
    logger.info("=== CloudByte Setup Starting ===")

    try:
        # Ensure all directories exist
        ensure_directories()
        logger.info(f"CloudByte directory: {get_cloudbyte_dir()}")
        logger.info(f"Data directory: {get_data_dir()}")
        logger.info(f"Logs directory: {get_logs_dir()}")

        # Initialize database
        db_manager = get_db_manager()
        initialize_database_with_manager(db_manager)

        # Verify schema
        if DatabaseSchema.verify_schema(db_manager.get_connection()):
            logger.info("Database schema verified successfully")
        else:
            logger.warning("Database schema verification failed")

        # Create default config if not exists.
        #
        # Deliberately minimal. The old `worker` and `llm` blocks are gone with the
        # task-queue/LLM subsystem, and none of the former `settings` keys were ever
        # read: log_level is never passed to setup_logging(), and the
        # enable_observations / enable_summaries gates were removed once observations
        # started coming from the MCP tool instead of an LLM.
        #
        # Only written when the file is ABSENT - existing config.json files are never
        # rewritten or pruned here, so any keys placed there by other tooling (e.g.
        # CENTRAL_URL / API_KEY) survive untouched. Stale keys are simply inert.
        config_file = get_config_file()
        if not config_file.exists():
            default_config = {
                "version": _plugin_version(),
                "created_at": get_now_ist_iso(),
                "settings": {},
            }
            write_json(config_file, default_config)
            logger.info("Created default configuration")

        logger.info("=== CloudByte Setup Complete ===")

    except Exception as e:
        logger.error(f"Setup failed: {e}", exc_info=True)
        sys.exit(1)


def _drain_guardrails_spool() -> None:
    """
    Write any spooled guardrail decisions to the database, for the hooks whose
    handler does not already drain. Stop, UserPromptSubmit and SessionEnd drain
    inside their handlers (after missed-pair recovery, see §3.23); this covers
    SessionStart (events left by a session that crashed or closed with no
    later hook) and SessionEnd's early return when the hook carries no
    session id. A no-op when the spool is empty (one directory listing).
    Never raises.
    """
    try:
        from src.guardrails import spool as _spool
        if not _spool.has_events():
            return
        from src.guardrails.db_writer import drain as _drain
        _drain()
    except Exception as _err:
        try:
            logger.warning(f"Guardrails audit drain error (non-fatal): {_err}")
        except Exception:
            pass


def session_start() -> None:
    """
    SessionStart hook - Called when a new Claude session starts.
    Delegates to the session_start handler.
    """
    setup_logging(log_to_file=True, log_to_console=False, log_dir=get_claude_logs_dir())
    _ensure_mcp_permission()
    handle_session_start()
    # Leftovers from a session that ended without a Stop (crash, closed window).
    _drain_guardrails_spool()


def user_prompt() -> None:
    """
    UserPromptSubmit hook - Called when user submits a prompt.
    Delegates to the user_prompt handler.
    """
    # Drains the guardrails spool itself, after missed-pair recovery.
    handle_user_prompt()


# NOTE: the guardrails PreToolUse hook is not dispatched from here. It fires on
# every governed tool call and this module's imports are heavy, so it runs from
# src/hook_entry.py instead.


def _read_hook_payload() -> dict:
    """The hook's JSON payload from stdin (bytes decoded as utf-8-sig); {} when unreadable."""
    try:
        raw = sys.stdin.buffer.read() if hasattr(sys.stdin, "buffer") else sys.stdin.read()
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8-sig")
        raw = (raw or "").strip()
        data = _json.loads(raw) if raw else {}
        return data if isinstance(data, dict) else {}
    except Exception as e:
        logger.debug(f"Could not read the hook payload: {e}")
        return {}


def _prompt_row_of(session_id: str, jsonl_prompt_id: str):
    """The session's USER_PROMPT row of a Claude prompt id, or None. Never raises."""
    try:
        from src.db.capture_writers import find_prompt_row
        from src.db.manager import get_db_connection
        return find_prompt_row(get_db_connection().cursor(), session_id, jsonl_prompt_id)
    except Exception:
        return None


def _scan_final_reply(text: str, prompt_row: str, session_id: str, cwd: str) -> None:
    """Scan Claude's final reply for sensitive values. Never blocks: findings are logged to
    SECURITY_SCAN_EVENT with masked text and shown as a notice."""
    try:
        from src.security.config import load_security_config
        from src.security.scanner import scan_text
        from src.security.masker import mask_text as _mask_response
        from src.security.db_writer import write_finding

        _sec_cfg = load_security_config(cwd=cwd, workspace_root=os.environ.get("CLAUDE_PROJECT_DIR"))
        if not (_sec_cfg.enabled and _sec_cfg.scope == "both" and text):
            return
        _sec_result = scan_text(text, _sec_cfg.response_config)
        if not _sec_result.findings:
            return
        _masked_response = _mask_response(text, _sec_result.findings)
        write_finding(
            session_id=session_id,
            scan_target="response",
            result=_sec_result,
            blocked=False,
            masked_text=_masked_response,
            platform="claude_code",
            prompt_id=prompt_row,
            config=_sec_cfg,
            session_root=os.environ.get("CLAUDE_PROJECT_DIR") or cwd,
        )
        _rms = _sec_result.scan_ms
        _rms_str = f"{_rms:.2f}" if _rms < 1 else f"{int(_rms)}"
        logger.info(
            f"Response scan: {len(_sec_result.findings)} finding(s) logged"
            f" [{_sec_result.scan_strategy}, {_rms_str}ms]"
        )
        _summary = ", ".join(f"{f.category} - {f.type}" for f in _sec_result.findings[:3])
        if len(_sec_result.findings) > 3:
            _summary += f" +{len(_sec_result.findings) - 3} more"
        print(_json.dumps({
            "systemMessage": (
                f"\u26a0\ufe0f Security: {len(_sec_result.findings)} sensitive item(s) detected"
                f" in Claude's response ({_summary})."
                f" Event logged to telemetry."
                f" To suppress known-safe or test values, manage your allowlist at"
                f" http://localhost:4723/security"
            )
        }))
    except Exception as _sec_err:
        logger.warning(f"Response scan error (non-fatal): {_sec_err}")


def stop() -> None:
    """
    Stop hook - Claude finished a turn.

    Stores everything the transcript holds that is not stored yet: the turn's final reply,
    every assistant message, tool calls (subagents and workflow agents included), token
    usage per model request, thinking, agents, mid-turn inputs and session events
    (src/integrations/claude/transcript_ingest.py). Reads only what earlier runs have not
    fully processed. Then scans the new final reply and drains the guardrails audit spool.
    Prompts themselves are stored by UserPromptSubmit; a turn it missed gets its row here.
    """
    setup_logging(log_to_file=True, log_to_console=False, log_dir=get_claude_logs_dir())
    logger.debug("Stop signal received")

    try:
        from src.integrations.claude.transcript_ingest import (
            ingest_transcript, mark_turn_outcome, resolve_transcript_path)

        # Run migrations before writing - handles mid-session plugin updates
        try:
            from src.db.schema import migrate_schema
            migrate_schema(get_db_manager().get_connection())
        except Exception as _me:
            logger.warning(f"Migration check failed in stop(): {_me}")

        hook_data = _read_hook_payload()
        from src.integrations.claude.hook_payloads import record as record_hook_payload
        record_hook_payload("Stop", hook_data)
        session_id = hook_data.get("session_id") or os.environ.get("CLAUDE_SESSION_ID")
        if not session_id:
            logger.warning("No session_id found - unable to process response data")
            return

        cwd = hook_data.get("cwd") or os.getcwd()
        jsonl_path = resolve_transcript_path(session_id, hook_data.get("transcript_path"), cwd)
        if jsonl_path is None:
            logger.warning(f"Transcript not found for session {session_id}")
            return

        # Claude Code's id of the turn that just ended (2.1.196+) and its last text: the turn is
        # over even if the transcript does not show it yet, and the text picks its final reply.
        _pid = hook_data.get("prompt_id")
        stop_pid = _pid if isinstance(_pid, str) and _pid else None
        hint = hook_data.get("last_assistant_message")
        result = ingest_transcript(
            jsonl_path, session_id, "stop", cwd=cwd,
            ended_prompt_ids=[stop_pid] if stop_pid else [],
            final_text_hints={stop_pid: hint} if stop_pid and isinstance(hint, str) and hint else None,
            latest_turn_ended=stop_pid is None,
        )
        logger.info(f"Stop: transcript {result.read}; stored {result.summary()}")
        if stop_pid:
            mark_turn_outcome(session_id, stop_pid, "completed")

        # The response scan: the reply of the turn that just ended. With Claude Code's prompt
        # id that is the hook's own last_assistant_message, whether or not the transcript has
        # caught up; never another turn's reply. Without it (before 2.1.196), the latest reply
        # stored now.
        if stop_pid:
            final = result.new_finals.get(stop_pid)
            if isinstance(hint, str) and hint.strip():
                row = final[0] if final else _prompt_row_of(session_id, stop_pid)
                final = (row, hint)
        else:
            final = list(result.new_finals.values())[-1] if result.new_finals else None
        if final is not None:
            _scan_final_reply(final[1], final[0], session_id, cwd)

        # Hook-only data that waited for the database (src/common/outbox.py).
        try:
            from src.common import outbox
            outbox.drain()
        except Exception as _ob_err:
            logger.warning(f"Outbox drain error (non-fatal): {_ob_err}")

        # Drain the guardrails audit spool after the tool writes above: the drain resolves
        # user_decision from each asked-about call's TOOL row.
        try:
            from src.guardrails.db_writer import drain as _drain_guardrails
            _drained = _drain_guardrails()
            if _drained:
                logger.info(f"Guardrails: {_drained} audit event(s) written")
        except Exception as _gr_err:
            logger.warning(f"Guardrails audit drain error (non-fatal): {_gr_err}")

        from src.db.manager import close_db
        close_db()
        logger.debug("Database connection closed")

    except Exception as e:
        logger.error(f"Stop handling failed: {e}", exc_info=True)


def _turn_ended_without_stop(event_name: str, outcome: str, reason_field: str) -> None:
    """
    A turn ended and Stop will not fire for it (the user interrupted it, or an API error ended
    it). Stores what the transcript holds of the turn now, then sets its outcome from the hook
    (`outcome`, with the payload's `reason_field` as the reason), by Claude Code's prompt id:
    the transcript may not show the end yet. Registered async, in its own hooks file. Never
    raises.
    """
    setup_logging(log_to_file=True, log_to_console=False, log_dir=get_claude_logs_dir())
    try:
        from src.integrations.claude.hook_payloads import record as record_hook_payload
        from src.integrations.claude.transcript_ingest import (
            ingest_transcript, mark_turn_outcome, resolve_transcript_path)
        hook_data = _read_hook_payload()
        record_hook_payload(event_name, hook_data)
        session_id = hook_data.get("session_id")
        if not session_id:
            return
        cwd = hook_data.get("cwd") or os.getcwd()
        jsonl_path = resolve_transcript_path(session_id, hook_data.get("transcript_path"), cwd)
        if jsonl_path is not None:
            result = ingest_transcript(jsonl_path, session_id, "stop", cwd=cwd)
            logger.info(f"{event_name}: transcript {result.read}; stored {result.summary()}")
        pid = hook_data.get("prompt_id")
        reason = hook_data.get(reason_field)
        if isinstance(pid, str) and pid:
            marked = mark_turn_outcome(session_id, pid, outcome, reason if isinstance(reason, str) else None)
            logger.info(f"{event_name}: turn {pid} {outcome} ({reason}){'' if marked else ', no row yet'}")
        try:
            from src.common import outbox
            outbox.drain()
        except Exception as _ob_err:
            logger.warning(f"Outbox drain error (non-fatal): {_ob_err}")
        _drain_guardrails_spool()
        from src.db.manager import close_db
        close_db()
    except Exception as e:
        logger.error(f"{event_name} handling failed: {e}", exc_info=True)


def interrupt() -> None:
    """Interrupt hook: the user stopped the turn (no Stop follows)."""
    _turn_ended_without_stop("Interrupt", "interrupted", "reason")


def stop_failure() -> None:
    """StopFailure hook: an API error ended the turn (no Stop follows)."""
    _turn_ended_without_stop("StopFailure", "api_error", "error")


def subagent_stop() -> None:
    """
    SubagentStop hook: an agent finished its work for a turn. Queues the run's end and the
    agent's final message (src/common/agent_facts.py) and drains the outbox, which writes it
    once the run is stored (usually at the parent turn's Stop). Registered async, in its own
    hooks file: the hook never keeps an agent running. Never raises.
    """
    setup_logging(log_to_file=True, log_to_console=False, log_dir=get_claude_logs_dir())
    try:
        from src.integrations.claude.hook_payloads import record as record_hook_payload
        from src.common.agent_facts import put_agent_stop
        hook_data = _read_hook_payload()
        record_hook_payload("SubagentStop", hook_data)
        queued = put_agent_stop(hook_data.get("session_id"), hook_data.get("agent_id"), hook_data.get("prompt_id"),
                                hook_data.get("last_assistant_message"), hook_data.get("agent_transcript_path"),
                                get_now_ist_iso())
        logger.info(f"SubagentStop: agent {hook_data.get('agent_id')} turn {hook_data.get('prompt_id')}"
                    f"{'' if queued else ' (not queued: no agent or turn id)'}")
        from src.common import outbox
        outbox.drain()
        from src.db.manager import close_db
        close_db()
    except Exception as e:
        logger.error(f"SubagentStop handling failed: {e}", exc_info=True)


def skill_shell_command() -> None:
    """
    PreSkillShellCommand hook: a shell command a skill injects while it loads (no tool call in
    the transcript). Records it (src/handlers/skill_shell_command.py); registered async in its
    own hooks file, so it never blocks the command. Never raises.
    """
    setup_logging(log_to_file=True, log_to_console=False, log_dir=get_claude_logs_dir())
    try:
        from src.integrations.claude.hook_payloads import record as record_hook_payload
        from src.handlers.skill_shell_command import handle_skill_shell_command
        hook_data = _read_hook_payload()
        record_hook_payload("PreSkillShellCommand", hook_data)
        queued = handle_skill_shell_command(hook_data)
        logger.info(f"PreSkillShellCommand: {hook_data.get('command_name')} {hook_data.get('tool_use_id')}"
                    f"{'' if queued else ' (not recorded: no session id)'}")
        from src.db.manager import close_db
        close_db()
    except Exception as e:
        logger.error(f"PreSkillShellCommand handling failed: {e}", exc_info=True)


def session_end() -> None:
    """
    SessionEnd hook - Called when a Claude session ends.
    Finalize session data and create summaries.
    Delegates to the session_end handler.
    """
    handle_session_end()
    # The handler drains too, but returns early when the hook has no session
    # id; this catches that case. A no-op when it already drained.
    _drain_guardrails_spool()


def capture_sweep() -> None:
    """The capture sweep's detached process (src/integrations/claude/capture_sweep.py)."""
    setup_logging(log_to_file=True, log_to_console=False, log_dir=get_claude_logs_dir())
    from src.integrations.claude.capture_sweep import run_sweep
    counts = run_sweep()
    logger.info(f"Capture sweep: {counts}")


def main():
    """
    Main entry point - dispatches to appropriate handler based on args.
    Called from hooks.json with command like:
        uv run --directory "D:/CloudByte_plugin/CloudByte" -m src.main setup
    """
    if len(sys.argv) < 2:
        print("Usage: python -m src.main <command>")
        print("Commands: setup, session_start, user_prompt, stop, session_end, guardrails, security, health")
        sys.exit(1)

    command = sys.argv[1]

    # A person's command, not a hook: its own arguments and exit code.
    if command == "guardrails":
        from src.guardrails.cli import main as guardrails_cli
        sys.exit(guardrails_cli(sys.argv[2:]))

    if command == "security":
        from src.security.cli import main as security_cli
        sys.exit(security_cli(sys.argv[2:]))

    if command == "health":
        from src.common.plugin_health import cli as health_cli
        sys.exit(health_cli(sys.argv[2:]))

    handlers = {
        "setup": setup,
        "session_start": session_start,
        "user_prompt": user_prompt,
        "stop": stop,
        "interrupt": interrupt,
        "stop_failure": stop_failure,
        "subagent_stop": subagent_stop,
        "skill_shell_command": skill_shell_command,
        "session_end": session_end,
        "capture_sweep": capture_sweep,
    }

    handler = handlers.get(command)
    if handler is None:
        print(f"Unknown command: {command}")
        print(f"Available commands: {', '.join(handlers.keys())}")
        sys.exit(1)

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