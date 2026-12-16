"""
Cursor PostToolUse Handler

Handles postToolUse (tool succeeded). Writes a TOOL row - preToolUse fires
first but carries nothing that postToolUse doesn't already have, so it stays
discovery-only (see tool_discovery.py); no correlation across hooks needed.

Field mapping:
  tool_id     <- tool_use_id (identical across preToolUse/postToolUse for
                 one tool call - used directly as the primary key, same
                 pattern as generation_id)
  prompt_id   <- generation_id
  tool_name   <- tool_name
  model       <- model
  input_json  <- tool_input, pre-serialized with json.dumps() the same way
                 Claude Code's own tool writes do (write_tool() itself
                 serializes again on top - matches Claude's existing
                 double-encoding rather than introducing a new format)
  output_json <- tool_output (already a JSON string from Cursor, passed
                 through as-is)
  duration_ms <- duration
  timestamp   <- stamped locally
  uuid, parent_uuid: left NULL - no Cursor equivalent.

beforeReadFile and afterFileEdit are intentionally NOT used for this -
postToolUse's tool_output already covers reads (file_path + content_length,
not full content), and postToolUse's tool_input already has the write's
full new content. afterFileEdit's precise diff would need fuzzy
generation_id+file_path matching (it carries no tool_use_id), which isn't
worth the fragility for data with no current consumer.
"""

import json

from src.common.logging import get_logger, setup_logging
from src.common.obs_instructions import CURSOR_OBS_REMINDER
from src.common.time_utils import get_now_ist_iso
from src.cursor.utils import obs_state
from src.cursor.utils.hook_io import debug, read_stdin_json
from src.cursor.utils.paths import get_cursor_logs_dir
from src.db.writers import DatabaseWriter


OBS_REMINDER = CURSOR_OBS_REMINDER


logger = get_logger(__name__)


def write_tool_row(hook_data: dict, output_json: str | None, keep_existing: bool = False) -> bool:
    """
    Write the TOOL row for a Cursor tool payload. True when a row was written.

    `keep_existing` leaves a row already stored under this tool_use_id alone:
    Cursor can reuse one id for two calls, and a failure must not overwrite
    the record of a call that ran.
    """
    tool_id = hook_data.get("tool_use_id")
    prompt_id = hook_data.get("generation_id")
    tool_input = hook_data.get("tool_input")

    if not tool_id or not prompt_id:
        logger.warning(
            f"Incomplete tool payload - tool_use_id={tool_id!r}, generation_id={prompt_id!r}. Skipping write."
        )
        return False

    from src.db.manager import get_db_connection
    from src.db.schema import migrate_schema
    connection = get_db_connection()
    migrate_schema(connection)

    if keep_existing and connection.execute(
        "SELECT 1 FROM TOOL WHERE tool_id = ? LIMIT 1", (tool_id,)
    ).fetchone():
        logger.info(f"Cursor tool {tool_id!r} already recorded; kept that record")
        return False

    return DatabaseWriter().write_tool({
        "tool_id": tool_id,
        "prompt_id": prompt_id,
        "tool_name": hook_data.get("tool_name"),
        "model": hook_data.get("model"),
        "input_json": json.dumps(tool_input) if tool_input is not None else None,
        "output_json": output_json,
        "timestamp": get_now_ist_iso(),
        "duration_ms": hook_data.get("duration"),
    })


def provenance_context(hook_data: dict, failed: bool = False, record: bool = True, screened=None) -> str | None:
    """
    The injection defence's ingress step (src/provguard/post_tool.py) for a
    Cursor tool call: taints the conversation when the call brought untrusted
    content in, and returns the warning for `additional_context`, or None.
    `screened` is the shield's verdict on the same result (defence_context).
    Only a call that could taint (fastpath.cursor_payload_may_taint, stdlib
    only) loads that code, unless the shield flagged it. Never raises;
    independent of the TOOL row write.
    """
    flagged = (getattr(screened, "level", None) in ("injection", "severe")
               and bool(getattr(screened, "escalate", False)))
    try:
        # The file marks this call's preToolUse staged, now that the write ran (pending.py).
        from src.provguard.fastpath import pending_waits
        if pending_waits():
            from src.provguard import pending
            pending.settle(hook_data.get("tool_use_id"), failed)
    except Exception as e:
        logger.warning(f"Injection defence could not settle file marks: {e}")
    try:
        from src.provguard import fastpath
        if not flagged and not fastpath.cursor_payload_may_taint(hook_data):
            if not fastpath.disabled() and fastpath.sweep_due():
                from src.provguard.state import StateStore
                StateStore().maintain()
            return None
        from src.provguard.post_tool import handle_cursor
        return handle_cursor(hook_data, failed=failed, record=record, screen=screened)
    except Exception as e:
        logger.warning(f"Injection defence ingress tracking failed: {e}")
        return None


def shield_screen(hook_data: dict, failed: bool = False):
    """The injection shield's Screened result for this Cursor result (src/shield/hooks.py), or None.
    Never raises."""
    try:
        from src.hook_entry import _shield_active
        if not _shield_active():
            return None
        from src.shield.hooks import screen_cursor
        return screen_cursor(hook_data, failed=failed)
    except Exception as exc:
        logger.warning(f"Injection shield skipped: {exc}")
        return None


def defence_context(hook_data: dict, failed: bool = False) -> str | None:
    """
    The injection defence's text for one Cursor result: the shield screens it
    first, then provguard taints with the shield's verdict (src/provguard/link.py).
    Provguard's taint notice comes first. Cursor cannot replace a result, so
    both can only warn. Never raises.
    """
    screened = shield_screen(hook_data, failed)
    texts = [provenance_context(hook_data, failed=failed, screened=screened), getattr(screened, "answer", None)]
    texts = [t for t in texts if t]
    return "\n\n".join(texts) if texts else None


def merge_context(output: dict, context: str | None) -> dict:
    """`output` with `context` added to its additional_context (after any already there)."""
    if not context:
        return output
    existing = output.get("additional_context")
    return {**output, "additional_context": f"{existing}\n\n{context}" if existing else context}


def handle_post_tool_use() -> None:
    """Handle Cursor's postToolUse hook: persist a TOOL row and inject OBS reminder."""
    debug("postToolUse handler triggered")
    setup_logging(log_to_file=True, log_to_console=False, log_dir=get_cursor_logs_dir())
    logger.info("=== Cursor PostToolUse Handler ===")

    output: dict = {}
    provenance: str | None = None

    try:
        hook_data = read_stdin_json()
        # First, and on its own: the taint must not depend on the TOOL row write.
        provenance = defence_context(hook_data)
        logger.info(f"postToolUse full payload: {json.dumps(hook_data, default=str)}")
        debug(f"payload keys: {list(hook_data.keys())}")

        written = write_tool_row(hook_data, hook_data.get("tool_output"))
        tool_id = hook_data.get("tool_use_id")
        if written:
            debug(f"tool stored - tool_id={tool_id}")
            logger.info(f"Cursor tool stored: tool_id={tool_id}")
        else:
            logger.warning(f"Cursor tool write failed - tool_id={tool_id}")

        session_id = hook_data.get("session_id") or hook_data.get("conversation_id")
        generation_id = hook_data.get("generation_id")
        if obs_state.check_and_mark(session_id, generation_id):
            output = {"additional_context": OBS_REMINDER}
            logger.info(
                f"Cursor OBS reminder injected - "
                f"session={session_id!r}, gen={generation_id!r}"
            )
        else:
            logger.debug(
                f"Cursor OBS reminder skipped (already injected this turn) - "
                f"gen={generation_id!r}"
            )

    except Exception as e:
        debug(f"ERROR - {e}")
        logger.error(f"Error in Cursor PostToolUse handler: {e}", exc_info=True)

    print(json.dumps(merge_context(output, provenance)))
