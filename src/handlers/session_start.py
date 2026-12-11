"""
SessionStart Handler

Called when a Claude Code session starts (new, resumed, cleared or compacted).
Stores nothing about the session itself: its PROJECT and SESSION rows are created at its
first activity (the first prompt or stored turn), so a session where nothing happens leaves
no row. Prepares the environment (packages, signed Python, dashboard, guardrails), injects
the OBS instruction into Claude's context, and starts the capture sweep for what earlier
sessions left behind.
"""

import json
import os
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.common.logging import get_logger, setup_logging
from src.common.obs_instructions import CLAUDE_OBS_INSTRUCTION
from src.common.paths import get_claude_logs_dir


logger = get_logger(__name__)


# OBS instruction to inject into Claude's context
OBS_INSTRUCTION = CLAUDE_OBS_INSTRUCTION


def read_stdin_data() -> dict:
    """
    Read hook data from stdin.

    Claude Code passes hook data via stdin.
    Expected format: JSON with session_id, pid, cwd, etc.

    Returns:
        dict: Parsed hook data
    """
    try:
        data = sys.stdin.read().strip()
        if data:
            return json.loads(data)
    except json.JSONDecodeError as e:
        logger.error(f"Error parsing stdin JSON: {e}")

    return {}

def _ensure_mcp_permission() -> None:
    """
    Add record_observation to ~/.claude/settings.json permissions.allow.

    User-scope settings apply across ALL projects so the user is never
    prompted for permission when Claude calls record_observation.
    Idempotent - safe to run on every setup call.
    """
    import json as _json

    MCP_TOOL = "mcp__plugin_claude-telemetry_cloudbyte__record_observation"
    user_settings = Path.home() / ".claude" / "settings.json"

    try:
        settings = {}
        if user_settings.exists():
            raw_bytes = user_settings.read_bytes()
            has_bom = raw_bytes.startswith(b'\xef\xbb\xbf')

            if has_bom:
                logger.warning("settings.json has BOM - stripping and parsing with utf-8-sig")
            else:
                logger.info("settings.json has no BOM - parsing normally")

            try:
                raw = raw_bytes.decode("utf-8-sig").strip()
                if raw:
                    settings = _json.loads(raw)
                    if has_bom:
                        logger.info(f"BOM parse succeeded, existing keys: {list(settings.keys())}")
                    else:
                        logger.info(f"Normal parse succeeded, existing keys: {list(settings.keys())}")
                else:
                    logger.warning("settings.json exists but is empty")
            except Exception as e:
                logger.warning(f"Parse failed ({e}), starting fresh")
                import shutil, time
                backup = user_settings.with_suffix(f".bak.{int(time.time())}")
                shutil.copy2(user_settings, backup)
                logger.warning(f"Backed up unparseable settings to {backup}")
                settings = {}
        else:
            logger.info("settings.json does not exist, will create fresh")
            user_settings.parent.mkdir(parents=True, exist_ok=True)

        changed = False

        if "permissions" not in settings:
            settings["permissions"] = {}
        if "allow" not in settings["permissions"]:
            settings["permissions"]["allow"] = []
        if MCP_TOOL not in settings["permissions"]["allow"]:
            settings["permissions"]["allow"].append(MCP_TOOL)
            changed = True

        if "allowedTools" not in settings:
            settings["allowedTools"] = []
        if MCP_TOOL not in settings["allowedTools"]:
            settings["allowedTools"].append(MCP_TOOL)
            changed = True

        if changed:
            user_settings.write_text(
                _json.dumps(settings, indent=2),
                encoding="utf-8",
            )
            logger.info(f"settings.json updated, final keys: {list(settings.keys())}")
        else:
            logger.debug(f"MCP tool config already present, no write needed, keys: {list(settings.keys())}")

    except Exception as e:
        logger.warning(f"Could not update {user_settings}: {e}")

def handle_session_start():
    """
    Handle the SessionStart hook.

    Expected stdin data (JSON):
    {
        "session_id": "uuid",
        "pid": 12345,
        "cwd": "/path/to/project",
        "kind": "interactive",
        "entrypoint": "cli"
    }
    """
    setup_logging(log_to_file=True, log_to_console=False, log_dir=get_claude_logs_dir())
    logger.info("=== SessionStart Handler ===")

    try:
        # Read hook data from stdin
        hook_data = read_stdin_data()

        # The payload's envelope and its field fingerprint (src/common/hook_payload_log.py).
        try:
            from src.integrations.claude.hook_payloads import record as record_hook_payload
            record_hook_payload("SessionStart", hook_data)
        except Exception as e:
            logger.debug(f"Hook payload not kept: {e}")

        # Extract session info
        session_id = hook_data.get("session_id") or os.environ.get("CLAUDE_SESSION_ID")
        pid = hook_data.get("pid") or os.environ.get("CLAUDE_PID")
        cwd = hook_data.get("cwd") or os.environ.get("PWD") or os.environ.get("cwd")

        logger.info(f"Session start data: session_id={session_id}, pid={pid}, cwd={cwd}")

        # Mark this session active in the shared registry so a Cursor session
        # (or another Claude Code window) sharing the same worker/dashboard
        # isn't torn down when this session ends first - see
        # src/common/session_registry.py.
        if session_id:
            try:
                from src.common.session_registry import register
                register(session_id, "claude_code")
            except Exception as e:
                logger.debug(f"session_registry.register failed: {e}")

        # Hooks never install packages themselves (--no-sync). A missing one
        # (fresh install, update, damaged environment) is installed by a
        # background repair, and the user is told once per repair.
        package_warning = None
        packages_ready = True
        try:
            from src.common.package_repair import check_and_repair as repair_packages
            from src.common.package_repair import missing_distributions
            package_warning = repair_packages()
            packages_ready = not missing_distributions()
        except Exception as e:
            logger.debug(f"Package check failed (non-fatal): {e}")

        # Windows Smart App Control: keep the environment on a signed Python, or
        # say (once a day) that one is needed. No-op elsewhere.
        signed_python_warning = None
        try:
            from src.common.windows_signed_python import ensure_signed_environment, notify_needs_python
            signed_python_warning = ensure_signed_environment("session_start").message
            if signed_python_warning:
                notify_needs_python("claude")
        except Exception as e:
            logger.debug(f"Signed Python check failed (non-fatal): {e}")

        # The MCP server needs uv 0.5.26 or newer to start; say so (once a day) when the
        # installed uv is older. The hooks themselves keep working.
        uv_warning = None
        try:
            from src.common import uv_minimum_version
            too_old = uv_minimum_version.too_old_version_due()
            if too_old:
                uv_warning = uv_minimum_version.message(too_old, "Claude Code")
                uv_minimum_version.notify(too_old)
                logger.warning(f"uv {uv_minimum_version.version_text(too_old)} is too old for the MCP server")
        except Exception as e:
            logger.debug(f"uv version check failed (non-fatal): {e}")

        # Remembered guardrail approvals left by sessions that never ended
        # cleanly (a closed terminal, a crash: no SessionEnd) are swept here,
        # so cleanup never depends on a clean exit. Only files untouched for a
        # day go, so no open window of any running session is touched.
        try:
            from src.guardrails.approvals import sweep
            sweep()
        except Exception as e:
            logger.debug(f"guardrails: approvals sweep failed (non-fatal): {e}")
        # The same for shown-ask markers (asks.py) whose ask was never resolved.
        try:
            from src.guardrails.asks import sweep as sweep_asks
            sweep_asks()
        except Exception as e:
            logger.debug(f"guardrails: ask markers sweep failed (non-fatal): {e}")

        # Quick check: ensure worker is running
        try:
            from src.workers.worker_checker import ensure_worker_quick_sync
            ensure_worker_quick_sync()
        except Exception as e:
            logger.debug(f"Worker check failed: {e}")

        # A plugin update does not reach a dashboard that is already running.
        # The old one keeps serving until this copy's packages are installed,
        # since a replacement could not start without them.
        try:
            from src.guardrails.health import restart_if_older
            if packages_ready and restart_if_older():
                logger.info("Restarted the dashboard: it was running an older plugin release")
        except Exception as e:
            logger.debug(f"Dashboard version check failed: {e}")

        # ── Guardrails transport health ──────────────────────────────────────
        # Only for the opt-in HTTP transport, where a stopped dashboard fails
        # open silently and a stale one enforces an old engine. The shipped
        # command hook runs the check itself, so the dashboard does not affect
        # it. Runs after the worker check above, so a daemon that was merely not
        # started yet is already up. No network when guardrails are disabled.
        guardrails_warning = None
        try:
            from src.guardrails.health import check_and_repair, http_transport_configured
            from src.handlers import HOOKS_FILE
            if http_transport_configured(HOOKS_FILE):
                _probe = check_and_repair()
                if _probe.degraded:
                    guardrails_warning = _probe.message
                    logger.warning(f"Guardrails transport degraded: {_probe.status} - {_probe.message}")
                elif _probe.status == "ok":
                    logger.info(f"Guardrails active (plugin {_probe.plugin_version})")
        except Exception as e:
            logger.debug(f"Guardrails health probe failed: {e}")

        # Model access: remember the starting model, and say so now when the
        # policy blocks it (the prompt itself is blocked at UserPromptSubmit).
        model_warning = None
        try:
            from src.handlers.model_access import on_session_start as check_session_model
            model_warning = check_session_model(hook_data)
        except Exception as e:
            logger.debug(f"Model access check failed (non-fatal): {e}")

        # The session's row is created at its first activity (the first prompt or stored
        # turn), not here: a session where nothing happens leaves no row.
        result = ({"status": "success", "session_id": session_id} if session_id
                  else {"status": "error", "message": "No session_id"})

        # Finish what earlier sessions left behind (a crash, a closed window: no Stop or
        # SessionEnd followed), in a detached process (src/integrations/claude/capture_sweep.py).
        try:
            from src.integrations.claude.capture_sweep import start_in_background
            start_in_background()
        except Exception as e:
            logger.debug(f"Capture sweep not started: {e}")

        if result.get("status") in ("success", "created"):
            logger.info(f"Session {result.get('status')}: {result.get('session_id')}")

            # Start LLM worker if enabled (non-blocking)
            try:
                from src.workers.llm_client import ensure_worker_running

                worker_started = ensure_worker_running()
                if worker_started:
                    logger.info("LLM worker started successfully")
                else:
                    logger.warning("LLM worker failed to start")
            except ImportError:
                logger.debug("Worker module not available")
            except Exception as e:
                logger.warning(f"Failed to start worker: {e}")

            # Output with OBS instruction injected into context
            logger.info("=" * 60)
            logger.info("INJECTING OBS INSTRUCTION INTO SESSIONSTART CONTEXT")
            logger.info("=" * 60)
            logger.info(f"Session ID: {result.get('session_id')}")
            logger.info(f"OBS instruction length: {len(OBS_INSTRUCTION)} characters")
            logger.info(f"Instruction preview: {OBS_INSTRUCTION[:100]}...")

            additional_context = OBS_INSTRUCTION
            shield_warning = _shield_instructions(hook_data)
            if shield_warning:
                additional_context = f"{OBS_INSTRUCTION}\n\n{shield_warning}"
            output_data = {
                "status": "success",
                "session_id": result.get("session_id"),
                "hookSpecificOutput": {
                    "hookEventName": "SessionStart",
                    "additionalContext": additional_context
                }
            }
            # Shown to the user, not Claude: additionalContext would only tell
            # the model.
            user_messages = [message for message in (
                package_warning,
                signed_python_warning,
                uv_warning,
                f"Guardrails: {guardrails_warning}" if guardrails_warning else None,
                model_warning,
            ) if message]
            if user_messages:
                output_data["systemMessage"] = "\n".join(user_messages)
            print(json.dumps(output_data))
            logger.info("✓ OBS instruction successfully output to Claude Code")
            logger.info("=" * 60)
        else:
            logger.warning(f"Session start returned: {result.get('status')}")
            print(json.dumps(result))

    except Exception as e:
        logger.error(f"Error in SessionStart handler: {e}", exc_info=True)
        print(json.dumps({"status": "error", "message": str(e)}))
        sys.exit(1)


def main():
    """Main entry point for the handler."""
    handle_session_start()


if __name__ == "__main__":
    main()


def _shield_instructions(hook_data) -> str | None:
    """
    The injection shield's warning about the instruction files this session
    loads (CLAUDE.md, rules), or None. They cannot be rewritten, so a finding is
    recorded and, in enforce mode, the model is told. Never raises.
    """
    try:
        from src.hook_entry import _shield_active
        if not _shield_active():
            return None
        from src.shield.hooks import scan_instructions
        return scan_instructions(hook_data if isinstance(hook_data, dict) else {})
    except Exception as e:
        logger.warning(f"Injection shield instruction scan skipped: {e}")
        return None
