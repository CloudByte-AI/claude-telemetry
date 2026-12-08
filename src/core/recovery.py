"""
Missed-turn recovery: store the turns no Stop hook stored.

Stop does not fire after an interrupt (a denied tool call, Esc), after a crash, or when
the hook itself failed. Two passes catch those turns, through the same transcript ingest
the Stop hook uses (src/integrations/claude/transcript_ingest.py), so a turn is stored the
same way whoever reads it:

  - UserPromptSubmit, before the new prompt is stored (incremental=True): reads only what
    its own earlier runs did not finish (its own saved position, apart from the Stop
    hook's), main transcript only;
  - SessionEnd (incremental=False): reads the whole transcript and every subagent file,
    saving no position: a once-per-session safety net.

Interrupt markers in the transcript ("[Request interrupted by user]" and "... for tool use")
give the turn its outcome and USER_PROMPT.status ('request' / 'tool_use'), as before.
"""

from src.common.logging import get_logger

logger = get_logger(__name__)

MCP_OBS_TOOL = "mcp__plugin_claude-telemetry_cloudbyte__record_observation"


def process_missed_pairs(session_id: str, cwd: str, incremental: bool = False,
                         transcript_path: str = None) -> dict:
    """
    Store what the transcript holds that is not stored yet.

    transcript_path: the hook payload's path (exact); else the session's stored absolute
    path; else the path rebuilt from cwd (older clients).

    Returns counts for the caller's log line: pass1 = prompt rows created for turns no hook
    stored, pass2 = final replies stored, tools = tool calls stored. Never raises.
    """
    counts = {"pass1": 0, "pass2": 0, "tools": 0}
    try:
        from src.integrations.claude.transcript_ingest import ingest_transcript, resolve_transcript_path

        path = resolve_transcript_path(session_id, transcript_path, cwd)
        if path is None:
            logger.debug(f"process_missed_pairs: no transcript for session {session_id}")
            return counts

        # Migrations before any write: this pass can run before any Stop of a new plugin version.
        try:
            from src.db.schema import migrate_schema
            from src.db.manager import get_db_manager
            migrate_schema(get_db_manager().get_connection())
        except Exception as _me:
            logger.warning(f"process_missed_pairs: migration check failed: {_me}")

        result = ingest_transcript(path, session_id, "recovery", cwd=cwd, full=not incremental)
        counts.update(pass1=result.prompts_created, pass2=result.responses, tools=result.tools_new)
        logger.debug(f"process_missed_pairs: transcript {result.read}; stored {result.summary()}")
    except Exception as exc:
        logger.error(f"process_missed_pairs failed: {exc}", exc_info=True)

    if counts["pass1"] or counts["pass2"]:
        logger.info(f"process_missed_pairs: pass1={counts['pass1']} pass2={counts['pass2']}")

    # Purge any duplicate observations already in the DB from prior runs
    # before the Bug #1 dedup guard was in place.
    try:
        from src.observations.writer import cleanup_duplicate_observations
        cleanup_duplicate_observations()
    except Exception as _ce:
        logger.warning(f"process_missed_pairs: cleanup_duplicate_observations failed: {_ce}")

    return counts
