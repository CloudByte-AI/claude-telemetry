"""
Claude Code's side of the hook payload log (src/common/hook_payload_log.py): the source names
its rows carry and the client version it reads from the hook environment. The shared log is
client-neutral; every Claude Code hook records through here.
"""

import os
from typing import Any, Optional

HOOK_SOURCE = "claude_hook"                  # HOOK_PAYLOAD / CAPTURE_FINGERPRINT source of a hook
TRANSCRIPT_SOURCE = "claude_transcript"      # CAPTURE_FINGERPRINT source of a transcript record


def record(event_name: Optional[str], payload: Any, conn=None) -> bool:
    """Keep a Claude Code hook payload's envelope and fingerprint. Never raises."""
    try:
        from src.common.hook_payload_log import record as record_payload
        from src.integrations.claude.message_kinds import client_version_from_env
        return record_payload(event_name, payload, source=HOOK_SOURCE,
                              client_version=client_version_from_env(os.environ), conn=conn)
    except Exception:
        return False
