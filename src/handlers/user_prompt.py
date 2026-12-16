"""
UserPromptSubmit Handler

Called when the user submits a prompt.
Stores the prompt in the USER_PROMPT and RAW_LOG tables.
Also reminds Claude to emit obs blocks in its response.

With Claude Code's prompt id (2.1.196+) the row's prompt_id is derived from it
(src/common/prompt_identity.py) and the id itself is kept as jsonl_prompt_id. The same
prompt delivered again stores nothing; other text under the same id is a message sent
while that turn runs (TURN_INPUT). Without the id (an older client) the row gets a random
prompt_id and the transcript reader links it by text; its non-ASCII prompts are left to
the transcript reader, because their text can differ between the two.
"""

import json
import os
import sys
from pathlib import Path

from src.common.text_repair import fix_text

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.common.logging import get_logger, setup_logging
from src.common.obs_instructions import CLAUDE_OBS_REMINDER
from src.common.paths import get_claude_logs_dir
from src.common.time_utils import get_now_ist_iso
from src.core.event_processor import process_user_prompt


logger = get_logger(__name__)


# Track sessions that have been initialized (in-memory for this handler process)
_initialized_sessions = set()


# ---------------------------------------------------------------------------
# Session helpers
# ---------------------------------------------------------------------------

def ensure_session_initialized(session_id: str, cwd: str, transcript_path: str = None) -> bool:
    """
    Ensure the session and project exist in the database: the session's row is created
    at its first prompt (SessionStart stores nothing). Checked once per session in this
    process. transcript_path: the hook payload's absolute path, stored on the session (an
    existing row with only a relative path gains it).

    Returns:
        bool: True if the session exists or was created
    """
    global _initialized_sessions

    if session_id in _initialized_sessions:
        return True

    from src.db.manager import get_db_connection
    from src.db.capture_writers import ensure_session
    from src.common.time_utils import get_now_ist_iso

    try:
        conn = get_db_connection()
        from src.common.prompt_identity import CLAUDE_CODE
        from src.integrations.claude.extractor import extract_project_info
        now = get_now_ist_iso()
        if ensure_session(conn.cursor(), session_id, cwd, transcript_path, now,
                          client=CLAUDE_CODE, project=extract_project_info(cwd or ""), activity_at=now):
            logger.info(f"Created session: {session_id}")
        conn.commit()
        _initialized_sessions.add(session_id)
        return True

    except Exception as e:
        logger.error(f"Error ensuring session initialized: {e}")
        return False


# ---------------------------------------------------------------------------
# OBS reminder constant
# ---------------------------------------------------------------------------

OBS_REMINDER = CLAUDE_OBS_REMINDER


# ---------------------------------------------------------------------------
# Text / content helpers
# ---------------------------------------------------------------------------

def filter_system_messages(content: str) -> str:
    """
    Filter out system/context messages from prompt content.

    Removes:
        - <ide_opened_file>…</ide_opened_file>
        - <ide_selection>…</ide_selection>
        - <system-reminder>…</system-reminder>
        - <user-prompt-submit-hook …>…</user-prompt-submit-hook>
        - <sessionstart-hook …>…</sessionstart-hook>
        - <task-notification>…</task-notification>

    Args:
        content: Raw prompt content (may include system messages)

    Returns:
        str: Cleaned prompt text with only the user's own words
    """
    if not content:
        return ""

    import re

    # Remove ANY <ide*> blocks (properly closed)
    content = re.sub(r"<ide[^>]*>[\s\S]*?</ide[^>]*>", "", content)
    # Remove unclosed <ide*> tags to end-of-string
    content = re.sub(r"<ide[^>]*>[\s\S]*?(?=<\w|$)", "", content)

    # Remove <system-reminder> blocks
    content = re.sub(
        r"<system-reminder>.*?</system-reminder>\s*", "", content, flags=re.DOTALL
    )

    # Remove <user-prompt-submit-hook …> blocks
    content = re.sub(
        r"<user-prompt-submit-hook.*?</user-prompt-submit-hook>\s*",
        "",
        content,
        flags=re.DOTALL,
    )

    # Remove <sessionstart-hook …> blocks
    content = re.sub(
        r"<sessionstart-hook.*?</sessionstart-hook>\s*", "", content, flags=re.DOTALL
    )
    content = re.sub(
        r"<sessionstart-hook-additional-context.*?</sessionstart-hook-additional-context>\s*",
        "",
        content,
        flags=re.DOTALL,
    )

    # Remove <task-notification> blocks (sub-agent completion notices, not real prompts)
    content = re.sub(
        r"<task-notification>.*?</task-notification>\s*", "", content, flags=re.DOTALL
    )

    return content.strip()


def _has_special_chars(text: str) -> bool:
    """Return True if text contains emojis or non-ASCII special characters."""
    return any(ord(c) > 127 for c in text)


def extract_user_text_from_hook_data(hook_data: dict) -> str:
    """
    Extract the user's actual text from hook data.

    Handles two formats:
        1. Simple string field  →  hook_data["prompt"] or hook_data["content"]
        2. Message-content array  →  hook_data["message"]["content"][*]["text"]

    System tags are stripped in both cases.

    Args:
        hook_data: Raw hook data from Claude Code (stdin JSON)

    Returns:
        str: Cleaned user text only
    """
    # Format 1 - simple string
    if "prompt" in hook_data:
        return filter_system_messages(hook_data["prompt"])
    if "content" in hook_data and isinstance(hook_data["content"], str):
        return filter_system_messages(hook_data["content"])

    # Format 2 - message.content array
    message = hook_data.get("message", {})
    if isinstance(message, dict):
        content_array = message.get("content", [])
        if isinstance(content_array, list):
            user_texts = []
            for item in content_array:
                if isinstance(item, dict) and item.get("type") == "text":
                    filtered = filter_system_messages(item.get("text", ""))
                    if filtered:
                        user_texts.append(filtered)
            return " ".join(user_texts).strip()

    return ""


def read_stdin_data() -> dict:
    """
    Read hook data from stdin (JSON).

    Claude Code passes hook data via stdin.

    Returns:
        dict: Parsed hook data, or {} on error
    """
    try:
        raw = sys.stdin.buffer.read() if hasattr(sys.stdin, "buffer") else sys.stdin.read()
        data = (raw.decode("utf-8-sig") if isinstance(raw, bytes) else raw).strip()
        if data:
            parsed = json.loads(data)
            return parsed if isinstance(parsed, dict) else {}
    except (ValueError, UnicodeDecodeError) as e:
        logger.error(f"Error parsing stdin JSON: {e}")

    return {}


def _raw_prompt(hook_data: dict) -> str:
    """The prompt exactly as the hook sent it (wrappers and tags kept, for classifying)."""
    if isinstance(hook_data.get("prompt"), str):
        return hook_data["prompt"]
    if isinstance(hook_data.get("content"), str):
        return hook_data["content"]
    message = hook_data.get("message", {})
    content = message.get("content", []) if isinstance(message, dict) else []
    if isinstance(content, list):
        return "\n\n".join(item.get("text", "") for item in content
                           if isinstance(item, dict) and item.get("type") == "text")
    return ""


def _prompt_time_facts(hook_data: dict, kind, turn_prompt_id) -> dict:
    """What the hook knows when the prompt is sent, stored with the row so its first upload is
    complete: the permission mode, the client version (hook environment AI_AGENT), the
    entrypoint (CLAUDE_CODE_ENTRYPOINT, else the transcript's latest record), the input kind."""
    from src.integrations.claude.message_kinds import client_version_from_env
    facts = {
        "mode": hook_data.get("permission_mode"),
        "client_version": client_version_from_env(os.environ),
        "entrypoint": os.environ.get("CLAUDE_CODE_ENTRYPOINT"),
        "input_kind": kind.kind,
        "command_name": kind.command_name,
        "link_method": "hook_prompt_id" if turn_prompt_id else None,
    }
    if not (facts["entrypoint"] and facts["client_version"]) and hook_data.get("transcript_path"):
        try:
            from src.integrations.claude.transcript_window import tail_fields
            tail = tail_fields(hook_data["transcript_path"])
            facts["entrypoint"] = facts["entrypoint"] or tail.get("entrypoint")
            facts["client_version"] = facts["client_version"] or tail.get("version")
        except Exception as e:
            logger.debug(f"Transcript tail unavailable: {e}")
    return facts


def _running_turn_row(session_id: str, turn_prompt_id) -> "tuple[str, str] | None":
    """(row, stored prompt text) of the turn this prompt id already belongs to, if it has a
    row: the hook fired again, for a message sent while that turn runs or for the same prompt
    delivered twice (a second copy of the plugin)."""
    if not (session_id and turn_prompt_id):
        return None
    try:
        from src.db.manager import get_db_connection
        from src.db.capture_writers import find_prompt_row
        cur = get_db_connection().cursor()
        row = find_prompt_row(cur, session_id, turn_prompt_id)
        if row is None:
            return None
        found = cur.execute("SELECT prompt FROM USER_PROMPT WHERE prompt_id = ?", (row,)).fetchone()
        return row, (found[0] if found else "") or ""
    except Exception as e:
        logger.debug(f"Running-turn lookup failed: {e}")
        return None


def _same_text(a: str, b: str) -> bool:
    return " ".join((a or "").split()) == " ".join((b or "").split())


def _store_turn_input(session_id: str, turn_prompt_id: str, row: str, kind, text: str) -> None:
    """A message sent while a turn runs: an input of that turn (TURN_INPUT), never a prompt.
    The transcript later records the same message; both compute the same id, from the text
    as Claude Code sent it (kind.text), not from the cleaned copy stored in `text`."""
    from src.common.time_utils import get_now_ist_iso
    from src.db.capture_writers import upsert_turn_input
    from src.db.manager import get_db_connection
    from src.integrations.claude import message_kinds as kinds
    from src.integrations.claude.transcript_parser import text_hash, turn_input_id
    input_kind = kinds.MID_TURN_MESSAGE if kind.kind in kinds.HUMAN_OPENER_KINDS else kind.kind
    conn = get_db_connection()
    sent = kind.text or text
    upsert_turn_input(conn.cursor(), {
        "input_id": turn_input_id(session_id, turn_prompt_id, input_kind, sent), "session_id": session_id,
        "prompt_id": row, "jsonl_prompt_id": turn_prompt_id, "input_kind": input_kind, "text": text,
        "text_hash": text_hash(sent), "source": "hook", "timestamp": get_now_ist_iso()})
    conn.commit()


# ---------------------------------------------------------------------------
# Main handler
# ---------------------------------------------------------------------------

def _set_system_message(answer: dict, guardrails_warning, attachment_note) -> None:
    """The notices for the user, not Claude's context: guardrails not ready, attached files
    left unchecked."""
    lines = [f"Guardrails: {guardrails_warning}"] if guardrails_warning else []
    if attachment_note:
        lines.append(attachment_note)
    if lines:
        answer["systemMessage"] = "\n".join(lines)


def handle_user_prompt():
    """
    Handle the UserPromptSubmit hook.

    Expected stdin data (JSON):
    {
        "session_id"      : "uuid",
        "transcript_path" : "/path/to/session.jsonl",
        "cwd"             : "/path/to/project",
        "message"         : {
            "content": [{"type": "text", "text": "user prompt here"}]
        }
    }

    NOTE: promptId and parentUuid are NOT present in hook stdin - they are
    read from the transcript file (with retry logic to avoid the race condition
    where the hook fires before Claude writes the entry to the JSONL).
    """
    setup_logging(log_to_file=True, log_to_console=False, log_dir=get_claude_logs_dir())
    logger.info("=== UserPromptSubmit Handler ===")

    # Ensure background worker is running (fast port check)
    try:
        from src.workers.worker_checker import ensure_worker_quick_sync
        ensure_worker_quick_sync()
    except Exception as e:
        logger.debug(f"Worker check failed: {e}")

    # ── Guardrails must be ready BEFORE this turn's tool calls ───────────────
    # Only for the opt-in HTTP transport, where the policy engine runs in the
    # dashboard. The port check above spawns without waiting and cannot see a
    # wedged or outdated process. No network when guardrails are disabled.
    _guardrails_warning = None
    try:
        from src.guardrails.health import ensure_ready, http_transport_configured
        from src.handlers import HOOKS_FILE
        if http_transport_configured(HOOKS_FILE):
            _gr = ensure_ready()
            if _gr.degraded:
                _guardrails_warning = _gr.message
                logger.warning(f"Guardrails not ready: {_gr.status} - {_gr.message}")
    except Exception as e:
        logger.debug(f"Guardrails readiness check failed: {e}")

    try:
        # ── Read hook data ───────────────────────────────────────────────────
        hook_data = read_stdin_data()

        # Consume provenance commands before logging, recovery, audit drain,
        # security scanning or USER_PROMPT writes.
        _prompt_text = fix_text(extract_user_text_from_hook_data(hook_data))
        try:
            from src.provguard.prompt import handle_prompt as _provenance_prompt
            _provenance_output = _provenance_prompt(hook_data, _prompt_text)
        except Exception as exc:
            logger.warning(f"Prompt provenance unavailable; other security checks continue: {exc}")
            _provenance_output = ({"decision": "block", "suppressOriginalPrompt": True,
                                   "reason": "CloudByte injection defence: command consumed; check unavailable."}
                                  if _prompt_text in ("#cloudbyte-clear", "#cloudbyte-status") else None)
        if _provenance_output is not None:
            print(json.dumps(_provenance_output))
            return

        # The payload's envelope (content hashed, never stored) and its field fingerprint.
        from src.integrations.claude.hook_payloads import record as record_hook_payload
        record_hook_payload("UserPromptSubmit", hook_data)

        # The prompt is logged by length only: this runs before the security scan,
        # so its text could hold the very secret or keyword the scan blocks.
        logger.info(f"hook_data keys: {list(hook_data.keys())}")
        for key, value in hook_data.items():
            if key != "prompt":
                logger.info(f"  {key}: {value}")
            else:
                logger.info(f"  {key}: (length={len(value)})")

        # ── Basic fields available directly in hook stdin ────────────────────
        session_id = (
            hook_data.get("session_id")
            or hook_data.get("sessionId")
            or os.environ.get("CLAUDE_SESSION_ID")
        )
        cwd = (
            hook_data.get("cwd")
            or hook_data.get("directory")
            or os.environ.get("PWD")
            or os.environ.get("cwd")
        )
        event_uuid = hook_data.get("uuid") or hook_data.get("id")
        event_timestamp = hook_data.get("timestamp") or hook_data.get("time")
        # Claude Code's own id for this turn (2.1.196+; absent before). A blocked
        # prompt is never stored, so its security event carries this to say
        # which turn it was.
        _hook_prompt_id = hook_data.get("prompt_id")
        turn_prompt_id = _hook_prompt_id if isinstance(_hook_prompt_id, str) and _hook_prompt_id else None

        # ── Heartbeat this session in the shared active-session registry ─────
        # Uses register() (not a separate "touch if exists" call) so a session
        # that resumed without SessionStart ever firing (e.g. Claude Code
        # started mid-session) still ends up tracked as active - register()
        # is a safe overwrite either way.
        if session_id:
            try:
                from src.common.session_registry import register
                register(session_id, "claude_code")
            except Exception as e:
                logger.debug(f"session_registry.register failed: {e}")

        # ── Fallback: recover any missed stop-hook pairs ─────────────────────
        # Covers mid-session tool denial / interrupt where stop hook didn't fire.
        # Runs before storing the new prompt so the previous turn is recovered first.
        if session_id and cwd:
            try:
                from src.core.recovery import process_missed_pairs
                # Incremental: reads only what earlier prompt-time runs did not finish.
                _counts = process_missed_pairs(session_id, cwd, incremental=True,
                                               transcript_path=hook_data.get("transcript_path"))
                _total = _counts.get("pass1", 0) + _counts.get("pass2", 0)
                if _total > 0:
                    logger.info(
                        f"UserPromptSubmit recovery: pass1={_counts.get('pass1',0)} pass2={_counts.get('pass2',0)}"
                    )
            except Exception as _re:
                logger.warning(f"UserPromptSubmit missed-pair recovery failed: {_re}")

        # Hook-only data that waited for the database (src/common/outbox.py).
        try:
            from src.common import outbox
            outbox.drain()
        except Exception as _ob_err:
            logger.warning(f"Outbox drain error (non-fatal): {_ob_err}")

        # ── Drain the guardrails audit spool ─────────────────────────────────
        # After recovery: a rejected tool call interrupts the turn so Stop never
        # drained it, and recovery has just written the TOOL row the drain needs.
        try:
            from src.guardrails.db_writer import drain as _drain_guardrails
            _drain_guardrails()
        except Exception as _gr_err:
            logger.warning(f"Guardrails audit drain error (non-fatal): {_gr_err}")

        # -- What kind of input this is (src/integrations/claude/message_kinds.py) --
        # A typed prompt, a command, shell-mode input, or a turn Claude Code started
        # itself (a background report, a peer message, a scheduled wake-up). The
        # transcript confirms or corrects the kind later.
        from src.integrations.claude import message_kinds as kinds
        kind = kinds.classify_hook_prompt(_raw_prompt(hook_data))
        is_system_turn = kind.kind in kinds.SYSTEM_OPENER_KINDS
        prompt_text = fix_text(kind.text)
        # What the security scan and the model check see: the whole prompt without the
        # context Claude Code adds, whatever its kind. The kind only decides how the prompt
        # is stored, so no text shape can skip a check. Empty only for a message that is
        # nothing but Claude Code's own blocks (a background report).
        checked_text = fix_text(extract_user_text_from_hook_data(hook_data))

        if not prompt_text and kind.kind != kinds.SHELL_INPUT:
            logger.warning("No prompt content provided (after filtering system messages)")
            print(json.dumps({"status": "error", "message": "No prompt content"}))
            return

        # ── Ensure SESSION exists before any DB write (including security events) ──
        # SessionStart may never have fired (mid-session plugin attach). The
        # security-block path returns early and used to skip bootstrap, so
        # write_finding() hit a SESSION FK error and the audit row was lost.
        if session_id and cwd:
            ensure_session_initialized(session_id, cwd, hook_data.get("transcript_path"))

        # ── Security scan - runs before USER_PROMPT write ────────────────────
        # If scanning is enabled and a finding is detected, the prompt is
        # blocked immediately. process_user_prompt() is never called so the
        # raw secret is never written to USER_PROMPT. All findings are logged
        # to SECURITY_SCAN_EVENT with the masked version of the prompt.
        try:
            # Ensure SECURITY_SCAN_EVENT table exists before writing.
            # migrate_schema() only runs in stop() by default - run it here
            # too so existing installs don't miss the first scan events.
            try:
                from src.db.schema import migrate_schema
                from src.db.manager import get_db_manager
                migrate_schema(get_db_manager().get_connection())
            except Exception as _me:
                logger.debug(f"Security migration check skipped: {_me}")

            from src.security.config import load_security_config
            from src.security.scanner import scan_text
            from src.security.masker import mask_text
            from src.security.db_writer import write_finding

            # The session's folder picks the workspace security profiles; the
            # payload cwd follows `cd`, CLAUDE_PROJECT_DIR does not.
            _sec_cfg = load_security_config(cwd=cwd, workspace_root=os.environ.get("CLAUDE_PROJECT_DIR"))
            if _sec_cfg.enabled and checked_text:
                _sec_result = scan_text(checked_text, _sec_cfg.prompt_config)
                if _sec_result.findings:
                    _masked = mask_text(checked_text, _sec_result.findings)
                    _sec_result.masked_text = _masked
                    write_finding(
                        session_id=session_id,
                        scan_target="prompt",
                        result=_sec_result,
                        blocked=True,
                        masked_text=_masked,
                        platform="claude_code",
                        prompt_id=turn_prompt_id,
                        config=_sec_cfg,
                        session_root=os.environ.get("CLAUDE_PROJECT_DIR") or cwd,
                    )
                    _ms = _sec_result.scan_ms
                    _ms_str = f"{_ms:.2f}" if _ms < 1 else f"{int(_ms)}"
                    logger.info(
                        f"Security scan: {len(_sec_result.findings)} finding(s) - blocking prompt "
                        f"[{_sec_result.scan_strategy}, {_ms_str}ms]"
                    )
                    _finding_lines = "\n".join(
                        f"  • {f.category} - {f.type} [{f.severity}]"
                        for f in _sec_result.findings
                    )
                    _reason = (
                        f"⚠️  Sensitive data detected and masked automatically!\n\n"
                        f"Detected:\n{_finding_lines}\n\n"
                        f"📊 Scanned {_sec_result.line_count} lines in {_ms_str}ms"
                        f" [strategy: {_sec_result.scan_strategy}]\n\n"
                        f"✅ Your prompt has been sanitized. Copy the masked version below to resubmit:\n\n"
                        f"{_masked}\n\n"
                        f"─────────────────────────────────────────────────────\n"
                        f"💡 False positive? If a detected value is a test credential, documentation\n"
                        f"   example, or placeholder that is safe to ignore, you can add it to your\n"
                        f"   allowlist via the CloudByte dashboard:\n\n"
                        f"   http://localhost:4723/security\n\n"
                        f"   Once added, that value will never be detected or block your prompt again."
                    )
                    _system_msg = (
                        f"⚠️ {len(_sec_result.findings)} sensitive item(s) detected and blocked."
                        f" Scanned {_sec_result.line_count} lines in {_ms_str}ms."
                        f" Event logged to telemetry."
                        f" To suppress known-safe values, add them to allowlist in"
                        f" ~/.cloudbyte/security/security_profile.yaml."
                    )
                    print(json.dumps({
                        "decision": "block",
                        "suppressOriginalPrompt": True,
                        "reason": _reason,
                        "systemMessage": _system_msg,
                    }))

                    # ── CLI's yellow warning is easy to miss with multiple sessions
                    # open, so also fire a native desktop popup - same content as
                    # the block reason above, including the masked prompt (copyable
                    # via the dialog's copy button). Detached + best-effort: never
                    # affects the block decision or the hook's own exit. The
                    # dialog's own header says the prompt was blocked and not sent.
                    try:
                        from src.security.notifier import notify_blocked_prompt
                        _dialog_msg = (
                            f"Detected:\n{_finding_lines}\n\n"
                            f"Scanned {_sec_result.line_count} lines in {_ms_str}ms"
                            f" [strategy: {_sec_result.scan_strategy}]\n\n"
                            f"Sanitized version you can send instead:\n\n"
                            f"{_masked}\n\n"
                            f"False positive? Add safe values to your allowlist:\n"
                            f"http://localhost:4723/security"
                        )
                        notify_blocked_prompt(_dialog_msg, masked_prompt=_masked)
                    except Exception as _notify_err:
                        logger.debug(f"Blocked-prompt popup skipped (non-fatal): {_notify_err}")

                    return
        except Exception as _sec_err:
            # Scan failure must never block the user - log and continue
            logger.warning(f"Security scan error (non-fatal, prompt proceeding): {_sec_err}")

        # -- Files the prompt attaches (`@path`) --------------------------------
        # Claude Code reads and sends them after this hook allows the prompt, with no tool
        # call: a secret in one, or a guardrails read rule against it, blocks the prompt here
        # (src/handlers/prompt_attachments.py). Never blocks on its own failure.
        _attachment_note = None
        if not is_system_turn and checked_text and "@" in checked_text:
            from src.handlers.prompt_attachments import check_prompt as check_attachments
            _attached = check_attachments(hook_data, checked_text, session_id=session_id, prompt_id=turn_prompt_id,
                                          cwd=cwd, project_dir=os.environ.get("CLAUDE_PROJECT_DIR"), logger=logger)
            if _attached is not None and _attached.verdict.block:
                logger.info(f"Prompt blocked: {len(_attached.verdict.blocked)} attached file check(s) failed")
                print(json.dumps({"decision": "block", "reason": _attached.verdict.block_text()}))
                sys.stdout.flush()
                _attached.notify()
                return
            if _attached is not None:
                _attachment_note = _attached.verdict.note_text()

        # -- Model access: block the prompt while a blocked model is in use --
        # Before the prompt is stored: a blocked prompt never ran. Fails open.
        try:
            from src.handlers.model_access import check_prompt as check_prompt_model
            _model_block = check_prompt_model(hook_data, prompt_id=turn_prompt_id) if checked_text else None
        except Exception as _model_err:
            logger.warning(f"Model access check error (non-fatal, prompt proceeding): {_model_err}")
            _model_block = None
        if _model_block is not None:
            logger.info("Prompt blocked: the session's model is not allowed by the guardrails policy")
            print(json.dumps(_model_block.answer))
            _model_block.notify()
            return

        _accepted = {
            "status": "success",
            "prompt_id": None,
            "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": OBS_REMINDER},
        }
        _set_system_message(_accepted, _guardrails_warning, _attachment_note)

        # -- A prompt id that already has a row ------------------------------
        # The same text is the same prompt delivered again (a second copy of the plugin on
        # this database): nothing to store. Other text is a message sent while that turn
        # runs (Claude Code fires this hook again with the running turn's prompt id): it
        # joins the turn (TURN_INPUT), it is never a second prompt.
        _running = _running_turn_row(session_id, turn_prompt_id)
        if _running:
            _running_row, _running_text = _running
            if _same_text(_running_text, prompt_text):
                logger.info(f"Prompt {turn_prompt_id} is already stored as {_running_row}: nothing to add")
            else:
                _store_turn_input(session_id, turn_prompt_id, _running_row, kind, prompt_text)
                logger.info(f"Mid-turn {kind.kind} stored as an input of the running turn {turn_prompt_id}")
            print(json.dumps(_accepted))
            return

        # -- Built-in commands and shell-mode input never run a model turn -----
        # No prompt row. Their session event comes from the transcript, keyed by the
        # record's own uuid, so it is stored once whichever read sees it.
        if kind.kind in (kinds.LOCAL_COMMAND, kinds.SHELL_INPUT):
            print(json.dumps(_accepted))
            return

        # -- A turn Claude Code started itself --------------------------------
        # Its own row, marked with its kind (message_kinds.SYSTEM_TURN_ROWS); with
        # the switch off it gets no row, as in 0.1.51.
        if is_system_turn and not kinds.SYSTEM_TURN_ROWS:
            print(json.dumps(_accepted))
            return

        # ── Defer prompts with emojis / special characters ───────────────────
        # Only for a client that sends no prompt id (before 2.1.196): its row is
        # matched to the transcript by text, and non-ASCII text can differ between
        # the two (unicode normalisation, ftfy). With a prompt id the row is bound
        # by id, so the text no longer matters and the prompt is stored now.
        if _has_special_chars(prompt_text) and not turn_prompt_id:
            logger.info(
                f"Prompt contains non-ASCII/emoji characters - deferring DB insert to stop hook "
                f"(length={len(prompt_text)})"
            )
            if session_id and cwd:
                ensure_session_initialized(session_id, cwd)
            _deferred = {
                "status": "deferred",
                "prompt_id": None,
                "hookSpecificOutput": {
                    "hookEventName": "UserPromptSubmit",
                    "additionalContext": OBS_REMINDER,
                },
            }
            _set_system_message(_deferred, _guardrails_warning, _attachment_note)
            print(json.dumps(_deferred))
            return

        # The row's id comes from Claude Code's own id for the turn (turn_prompt_id,
        # 2.1.196+; src/common/prompt_identity.py), which is also kept as jsonl_prompt_id:
        # every later writer finds or computes the same row. Without it (an older client)
        # the row gets a random id and the transcript reader links it by its text.
        from src.common.prompt_identity import CLAUDE_CODE, prompt_row_id
        prompt_id = prompt_row_id(CLAUDE_CODE, session_id, turn_prompt_id) if turn_prompt_id and session_id else None
        parent_uuid = None
        
        # ── Store prompt in DB ───────────────────────────────────────────────
        logger.info(
            f"Storing prompt: session_id={session_id}, "
            f"prompt_id={prompt_id}, parent_uuid={parent_uuid}, "
            f"length={len(prompt_text)}"
        )

        result = process_user_prompt(
            prompt=prompt_text,
            session_id=session_id,
            prompt_id=prompt_id,
            parent_uuid=parent_uuid,      # FIX 2: now actually populated
            event_uuid=event_uuid,
            event_timestamp=event_timestamp,
            cwd=cwd,
            transcript_prompt_id=turn_prompt_id,
            facts=_prompt_time_facts(hook_data, kind, turn_prompt_id),
        )

        logger.info(f"Prompt stored: {result.get('prompt_id')} ({kind.kind})")

        # ── Inject OBS reminder into Claude's context ────────────────────────
        logger.info("=" * 60)
        logger.info("INJECTING OBS REMINDER INTO USERPROMPTSUBMIT CONTEXT")
        logger.info("=" * 60)
        logger.info(f"Prompt ID : {result.get('prompt_id')}")
        logger.info(f"Reminder  : {OBS_REMINDER}")

        output_data = {
            "status": "success",
            "prompt_id": result.get("prompt_id"),
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": OBS_REMINDER,
            },
        }
        # Shown to the user, not added to Claude's context: the developer must
        # act on it, not the model.
        _set_system_message(output_data, _guardrails_warning, _attachment_note)
        print(json.dumps(output_data))
        logger.info("✓ OBS reminder successfully output to Claude Code")
        logger.info("=" * 60)

    except Exception as e:
        logger.error(f"Error in UserPromptSubmit handler: {e}", exc_info=True)
        print(json.dumps({"status": "error", "message": str(e)}))
        sys.exit(1)


def main():
    """Main entry point for the handler."""
    handle_user_prompt()


if __name__ == "__main__":
    main()
