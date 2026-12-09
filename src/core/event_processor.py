"""
Event Processor Module

Creates the USER_PROMPT/RAW_LOG records on prompt submit, for the Claude Code hooks (the
PROJECT/SESSION rows come from the first prompt or stored turn: capture_writers.ensure_session).

Everything downstream of a prompt (responses, tools, thinking, tokens) is written
by src/main.py's stop hook and src/core/recovery.py, which read the JSONL
directly - this module deliberately does not duplicate that.
"""

from pathlib import Path
from typing import Any, Dict, Optional

from src.common.logging import get_logger
from src.common.git_utils import resolve_git_branch
from src.common.time_utils import to_ist
from src.integrations.claude.reader import get_claude_dir
from src.db.writers import DatabaseWriter


logger = get_logger(__name__)


class EventProcessor:
    """
    Processes Claude Code session events and writes them to the database.
    """

    def __init__(self, claude_dir: Optional[Path] = None, db_writer: Optional[DatabaseWriter] = None):
        """
        Initialize the event processor.

        Args:
            claude_dir: Optional custom path to .claude directory
            db_writer: Optional DatabaseWriter instance
        """
        self.claude_dir = claude_dir or get_claude_dir()
        self.db_writer = db_writer or DatabaseWriter()

    def process_user_prompt(
        self,
        prompt: str,
        session_id: str,
        prompt_id: Optional[str] = None,
        parent_uuid: Optional[str] = None,
        event_uuid: Optional[str] = None,
        event_timestamp: Optional[str] = None,
        cwd: Optional[str] = None,
        transcript_prompt_id: Optional[str] = None,
        facts: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Process a user prompt event.

        Args:
            prompt: The user's prompt text (already filtered)
            session_id: Session UUID
            prompt_id: Optional prompt ID
            parent_uuid: Optional parent UUID
            event_uuid: Original event UUID from JSONL (if available)
            event_timestamp: Original event timestamp from JSONL (if available)
            cwd: Optional current working directory
            transcript_prompt_id: The transcript's promptId for this turn, when the hook
                provides it (stored as jsonl_prompt_id)
            facts: What the hook knows at prompt time, stored with the row so its first
                upload is complete: mode, client_version, entrypoint, input_kind,
                command_name, link_method (None values are skipped)

        Returns:
            Dict with processed data
        """
        import uuid
        from datetime import datetime

        logger.debug(f"Processing user prompt for session: {session_id}")

        prompt_data = {
            "prompt_id": prompt_id or str(uuid.uuid4()),
            "session_id": session_id,
            # The transcript record's uuid, filled when the transcript is read (no hook sends it).
            "uuid": event_uuid,
            "parent_uuid": parent_uuid,
            "prompt": prompt,
            "cwd": cwd,  # Pass cwd for project/session creation if needed
            "timestamp": to_ist(event_timestamp),  # Use original if available, will fallback to IST now if None
            # Stamped HERE, at prompt time, not later from the JSONL. The JSONL
            # gitBranch field is unreliable (Claude Code writes the literal
            # string "HEAD" even inside a healthy repo on a normal branch), and
            # the sync/recovery passes that would otherwise supply it can run
            # minutes to days after the fact - long enough for the working tree
            # to have switched branches. Resolving against cwd now is the only
            # moment the answer is guaranteed to match what the user was
            # actually on. Mirrors what the Cursor beforeSubmitPrompt hook does.
            "git_branch": resolve_git_branch(cwd),
            "jsonl_prompt_id": transcript_prompt_id,
        }
        prompt_data.update({k: v for k, v in (facts or {}).items() if v is not None})

        success = self.db_writer.write_user_prompt(prompt_data)

        # Also store as raw log
        raw_log = {
            "id": str(uuid.uuid4()),
            "session_id": session_id,
            "uuid": prompt_data["uuid"],
            "parent_uuid": parent_uuid,
            "type": "user",
            "raw_json": f'{{"type": "user", "prompt": "{prompt[:100]}..."}}',
            "timestamp": prompt_data["timestamp"],
            "cwd": cwd,  # Include cwd for session creation
        }
        self.db_writer.write_raw_log(raw_log)

        return {
            "prompt_id": prompt_data["prompt_id"],
            "status": "success" if success else "error",
        }

# Convenience functions

def process_user_prompt(
    prompt: str,
    session_id: str,
    prompt_id: Optional[str] = None,
    parent_uuid: Optional[str] = None,
    event_uuid: Optional[str] = None,
    event_timestamp: Optional[str] = None,
    cwd: Optional[str] = None,
    transcript_prompt_id: Optional[str] = None,
    facts: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Process user prompt event."""
    processor = EventProcessor()
    return processor.process_user_prompt(prompt, session_id, prompt_id, parent_uuid, event_uuid, event_timestamp, cwd,
                                         transcript_prompt_id, facts)
