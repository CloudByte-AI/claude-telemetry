"""
Lookups the transcript ingest (src/integrations/claude/transcript_ingest.py) uses to find a
USER_PROMPT row when Claude Code's prompt id is not enough:

  find_db_prompt()  the session's row bound to a transcript prompt id, else, for a client
                    that sends no prompt id to UserPromptSubmit (before 2.1.196), a
                    normalised exact text match, then a substring match (both sides longer
                    than 20 characters, so "ok" or "yes" never match a longer prompt), among
                    the session's rows with no response yet AND no transcript prompt id yet.
                    A row bound to another transcript prompt is never taken. For a client
                    that does send prompt ids (a row an older copy of the plugin stored):
                    exact_only and near, the same text stored at about the same time.
  prompt_at()       the session's latest prompt at or before a time: where the work of a turn
                    Claude Code started itself goes when such turns get no row of their own
                    (message_kinds.SYSTEM_TURN_ROWS off) and no launching call is known.
"""

import re
from datetime import datetime
from typing import Any, Optional

from src.common.time_utils import to_ist
from src.common.logging import get_logger

logger = get_logger(__name__)

FUZZY_MIN_CHARS = 20
# exact_only matching with `near`: how far the row's time may be from the transcript's prompt.
NEAR_WINDOW_SECONDS = 120


def norm_text(text: Optional[str]) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def find_db_prompt(cursor, session_id: str, transcript_prompt_id: Optional[str],
                   prompt_text: Optional[str], exact_only: bool = False,
                   near: Optional[str] = None) -> Optional[str]:
    """The USER_PROMPT row (prompt_id) of one transcript prompt in a session, or None.
    exact_only: no substring match. near: only a row stored within NEAR_WINDOW_SECONDS of
    this time (rows with no readable time never match)."""
    if transcript_prompt_id:
        cursor.execute(
            "SELECT prompt_id FROM USER_PROMPT WHERE session_id = ? AND jsonl_prompt_id = ? "
            "ORDER BY timestamp, rowid LIMIT 1",
            (session_id, transcript_prompt_id),
        )
        row = cursor.fetchone()
        if row:
            return row[0]

    cursor.execute(
        """
        SELECT p.prompt_id, p.prompt, p.timestamp FROM USER_PROMPT p
        LEFT JOIN RESPONSE r ON r.prompt_id = p.prompt_id
        WHERE p.session_id = ? AND r.message_id IS NULL AND p.jsonl_prompt_id IS NULL
        ORDER BY p.timestamp DESC LIMIT 30
        """,
        (session_id,),
    )
    candidates = cursor.fetchall()
    if near is not None:
        candidates = [c for c in candidates if _seconds_apart(c[2], near) is not None
                      and _seconds_apart(c[2], near) <= NEAR_WINDOW_SECONDS]
    candidates = [(cand_id, cand_text) for cand_id, cand_text, _ in candidates]
    want = norm_text(prompt_text)
    for cand_id, cand_text in candidates:
        if norm_text(cand_text) == want:
            return cand_id
    if len(want) > FUZZY_MIN_CHARS and not exact_only:
        for cand_id, cand_text in candidates:
            have = norm_text(cand_text)
            if len(have) > FUZZY_MIN_CHARS and (want in have or have in want):
                return cand_id
    return None


def _parse(ts: Any) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None


def _seconds_apart(a: Any, b: Any) -> Optional[float]:
    """Seconds between two ISO times; None when either is unreadable or only one has an offset."""
    first, second = _parse(a), _parse(b)
    if first is None or second is None:
        return None
    try:
        return abs((first - second).total_seconds())
    except TypeError:
        return None


def prompt_at(cursor, session_id: str, at: Any) -> Optional[tuple]:
    """(prompt_id, timestamp) of the session's latest stored prompt at or before `at` (a transcript
    timestamp), or None."""
    when = _parse(to_ist(at))
    if when is None:
        return None
    cursor.execute("SELECT prompt_id, timestamp FROM USER_PROMPT WHERE session_id = ?", (session_id,))
    best = None
    for pid, ts in cursor.fetchall():
        t = _parse(ts)
        if t is None or t > when:
            continue
        if best is None or t >= best[1]:
            best = (pid, t, ts)
    return (best[0], best[2]) if best else None
