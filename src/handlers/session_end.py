"""
SessionEnd Handler

Called when a Claude Code session ends. Records the session's end and writes the outbox,
shuts down the shared worker/dashboard if no other session (Claude Code or Cursor) needs
it, then reads the transcript for anything the Stop hook missed and drains the guardrails
audit spool (its decisions read the rows that read stores). Claude Code gives this hook
about 1.5 s; a read cut short is redone by the capture sweep.
"""

import json
import os
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.common.logging import get_logger, setup_logging
from src.common.paths import get_claude_logs_dir


logger = get_logger(__name__)


def read_stdin_data() -> dict:
    """
    Read hook data from stdin.

    Claude Code passes hook data via stdin.
    Expected format: JSON with session_id, etc.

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


def _record_session_end(session_id: str, reason) -> bool:
    """SESSION.ended_at and end_reason, for a session that has its row. True when written.
    Never raises."""
    try:
        from src.common.time_utils import get_now_ist_iso
        from src.db.manager import get_db_connection
        conn = get_db_connection()
        cur = conn.execute("UPDATE SESSION SET ended_at = ?, end_reason = ? WHERE session_id = ?",
                           (get_now_ist_iso(), reason or "other", session_id))
        conn.commit()
        return cur.rowcount > 0
    except Exception as e:
        logger.warning(f"Could not record the session end: {e}")
        return False


def _drain_outbox() -> None:
    """Write the hook-only data that waited for the database (src/common/outbox.py). An item
    whose row is not stored yet keeps waiting. Never raises."""
    try:
        from src.common import outbox
        outbox.drain()
    except Exception as e:
        logger.warning(f"Outbox drain error (non-fatal): {e}")


def handle_session_end():
    """
    Handle the SessionEnd hook with summary generation.

    Expected stdin data (JSON):
    {
        "session_id": "uuid"
    }

    Process (cheap and important first):
    1. Read session_id from stdin
    2. Record the session's end; drain the outbox
    3. Shut down the shared worker/dashboard if no other session needs it
    4. Read the transcript for what the Stop hook missed, end a row it created, drain
       the outbox again and the guardrails audit spool
    """
    setup_logging(log_to_file=True, log_to_console=False, log_dir=get_claude_logs_dir())
    logger.info("=== SessionEnd Handler ===")

    try:
        # Read hook data from stdin
        hook_data = read_stdin_data()
        logger.info(f"Hook data received: {hook_data}")

        # The payload's envelope and its field fingerprint (src/common/hook_payload_log.py).
        try:
            from src.integrations.claude.hook_payloads import record as record_hook_payload
            record_hook_payload("SessionEnd", hook_data)
        except Exception as e:
            logger.debug(f"Hook payload not kept: {e}")

        # Extract session data
        session_id = hook_data.get("session_id") or os.environ.get("CLAUDE_SESSION_ID")

        logger.info(f"Session end: session_id={session_id}")

        if not session_id:
            logger.warning("No session_id provided")
            print(json.dumps({"status": "error", "message": "No session_id"}))
            return

        # Remembered guardrail approvals end with the session; leftovers of
        # sessions that never ended cleanly are swept here too.
        try:
            from src.guardrails.approvals import forget_session, sweep
            forget_session(session_id)
            sweep()
        except Exception as exc:
            logger.debug(f"guardrails: could not clear remembered approvals (non-fatal): {exc}")
        try:
            from src.guardrails.asks import sweep as sweep_asks
            sweep_asks()
        except Exception as exc:
            logger.debug(f"guardrails: ask markers sweep failed (non-fatal): {exc}")

        # Claude Code gives a plugin's SessionEnd hook about 1.5 s whatever its own timeout and
        # then ends it, so the cheap writes come first and the full read of the transcript last:
        # cut short, it is redone by the capture sweep (src/integrations/claude/capture_sweep.py).

        # -- The session's end ------------------------------------------------
        # A session where something happened has its row (stored at its first prompt); one
        # where nothing happened has none, and gets none. A row the final read creates gets
        # its end after that read.
        _reason = hook_data.get("reason") if isinstance(hook_data.get("reason"), str) else None
        ended = _record_session_end(session_id, _reason)

        # Hook-only data that waited for the database. (The guardrails audit spool waits for
        # the read below: an ask's decision is read from the TOOL row the read may still store.)
        _drain_outbox()

        # Kill worker process - but only if no other session (this or another
        # Claude Code window, or a Cursor session) is still relying on the
        # shared worker/dashboard at localhost:4723. See
        # src/common/session_registry.py and shutdown_worker_if_no_active_sessions().
        logger.info("🚀 Checking whether it's safe to shut down the shared worker...")

        # Returns False when another session is still active, so report what
        # actually happened rather than always claiming the worker was killed.
        shutdown_attempted = False
        try:
            from src.workers.kill_worker import shutdown_worker_if_no_active_sessions
            shutdown_attempted = shutdown_worker_if_no_active_sessions(session_id)
        except Exception as e:
            logger.error(f"❌ Failed to run kill_worker functions: {e}", exc_info=True)

        # ── Fallback: recover any missed stop-hook pairs ─────────────────────
        # Covers the case where the user denied a tool / interrupted on the
        # last turn of the session, preventing the stop hook from firing.
        try:
            from src.db.manager import get_db_connection
            _conn = get_db_connection()
            _row = _conn.cursor().execute(
                "SELECT cwd FROM SESSION WHERE session_id = ? LIMIT 1", (session_id,)
            ).fetchone()
            _cwd = (_row[0] if _row else None) or hook_data.get("cwd")
            if _cwd or hook_data.get("transcript_path"):
                from src.core.recovery import process_missed_pairs
                _counts = process_missed_pairs(session_id, _cwd,
                                               transcript_path=hook_data.get("transcript_path"))
                _total = _counts.get("pass1", 0) + _counts.get("pass2", 0)
                if _total > 0:
                    logger.info(
                        f"SessionEnd recovery: pass1={_counts.get('pass1',0)} pass2={_counts.get('pass2',0)}"
                    )
        except Exception as _re:
            logger.warning(f"SessionEnd missed-pair recovery failed: {_re}")
        if not ended:
            _record_session_end(session_id, _reason)
        _drain_outbox()

        # ── Drain the guardrails audit spool ─────────────────────────────────
        # A tool rejected on the session's last turn has no later Stop or
        # prompt to drain it. Recovery above has just written its TOOL row.
        try:
            from src.guardrails.db_writer import drain as _drain_guardrails
            _drain_guardrails()
        except Exception as _gr_err:
            logger.warning(f"Guardrails audit drain error (non-fatal): {_gr_err}")

        logger.info("Session end handler completing...")

        # Return response
        print(json.dumps({
            "status": "success",
            "session_id": session_id,
            "message": (
                "Session end logged. Worker shut down."
                if shutdown_attempted
                else "Session end logged. Worker left running for other active sessions."
            ),
        }))

        logger.info("Session end handler completed successfully")

    except Exception as e:
        logger.error(f"Error in SessionEnd handler: {e}", exc_info=True)
        print(json.dumps({"status": "error", "message": str(e)}))
        sys.exit(1)


def main():
    """Main entry point for the handler."""
    handle_session_end()


if __name__ == "__main__":
    main()
