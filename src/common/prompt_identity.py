"""
The id of a USER_PROMPT row, for any client.

A client that names its own turns at prompt time (Claude Code's `prompt_id`, sent on every
hook from 2.1.196) gets a prompt row whose `prompt_id` is derived from that name: a UUID5 of
the client, the session and the client's turn id. Every writer computes the same id for the
same turn (the prompt hook, the transcript reader, the recovery pass, a second copy of the
plugin on the same database), so the row is written once whoever gets there first, and a
repeated write changes nothing. The session is part of the key because a resumed or forked
session can carry an earlier session's turn ids. The client's own id is kept as it is in
`jsonl_prompt_id`.

A turn the client does not name (an older client) keeps a random id and is linked to its
transcript turn afterwards (src/core/prompt_match.py).

Contract: stdlib only; never raises for any input; the namespace below never changes, because
stored rows carry ids derived from it.
"""

import re
import uuid
from typing import Optional, Tuple

CLAUDE_CODE = "claude_code"                  # SESSION.client of a Claude Code session
# Claude Code sends its prompt id on every hook from this version on.
CLAUDE_PROMPT_ID_VERSION = (2, 1, 196)

_NAMESPACE = uuid.UUID("ca72b6f6-ac20-5d03-a06e-67f9e867aba1")
_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def prompt_row_id(client: str, session_id: str, client_prompt_id: str) -> str:
    """USER_PROMPT.prompt_id of the turn `client_prompt_id` of `session_id`."""
    return str(uuid.uuid5(_NAMESPACE, f"{client}:{session_id}:{client_prompt_id}"))


def version_tuple(version: Optional[str]) -> Optional[Tuple[int, int, int]]:
    """(major, minor, patch) of a version text such as "2.1.335"; None when there is none."""
    match = _VERSION.search(version or "")
    return tuple(int(part) for part in match.groups()) if match else None


def claude_sends_prompt_ids(version: Optional[str]) -> Optional[bool]:
    """Whether a Claude Code version sends its prompt id to hooks; None when unknown."""
    parsed = version_tuple(version)
    return None if parsed is None else parsed >= CLAUDE_PROMPT_ID_VERSION
