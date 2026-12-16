"""Provguard and the injection shield, working together.

Provguard decides by channel: once a session reads untrusted content, its taint
rules deny or ask, whatever the content said. The shield decides by content: it
reads each tool result before the model does. Each covers the other's gap:

  - Provguard asks about every risky action after any untrusted read, even a
    harmless one. The shield can say the content was clean.
  - The shield misses attacks it cannot recognise. Provguard still asks.

So the shield's verdict on each untrusted read is kept on the session (state
"hot" and "unclean", StateStore.taint), and the gate reads the session's heat:

  hot    the shield found injected instructions (injection or severe) in
         outside content this session read. Every taint rule that would ask
         blocks instead, and rules that only record are enforced. With
         escalate_on_injection, such a finding taints the session even when the
         profile trusts that outside channel (an allowlisted MCP server, web
         switched off as a source).

The developer's own content (the project, their repositories, trusted folders,
localhost, instruction files: channels.is_local) never makes a session hot or
tainted, whatever the shield finds in it. The shield only warns there: prompt
code quotes attacks on purpose, and reading your own files must not block.
  cold   every untrusted read in this session was screened and found clean.
         With relax_when_clean, rules over RELAXABLE operations (web search,
         running code the session changed) let the call run without asking.
         Nothing that sends data out, reads secrets, changes agent config or
         calls an MCP action is ever relaxed.
  warm   anything else: a read the shield did not screen (shield off, a tool it
         skips, an exempt path, a result too large to screen fully, a pasted
         prompt), or an uncertain finding. Provguard's rules apply unchanged.

Both switches live in the shield's policy file (src/shield/policy.py), not in
provguard's profile: the profile rejects unknown keys, so adding them there
would turn an older plugin's provguard back to observe. With no shield policy
on the machine there is no heat, and provguard behaves exactly as it did.
"""
from __future__ import annotations

from dataclasses import dataclass

HOT = frozenset({"injection", "severe"})
LEVELS = frozenset({"clean", "uncertain", "injection", "severe"})

# Operations a cold session may run without asking: they neither send data off
# the machine nor change what controls the agent.
RELAXABLE = frozenset({"net.web.search", "exec.script"})

# decision_source of a relaxed call's event (the server counts it apart from "allowed").
RELAXED_SOURCE = "shield-relaxed"

# adjust's note when a finding turned the decision into a block: the gate then
# names the flagged source (flagged), not the first one the session read.
ESCALATED = ", where the shield found injected instructions"


@dataclass(frozen=True)
class Link:
    escalate: bool = True
    relax: bool = True


def settings() -> Link | None:
    """The shield policy's link switches, or None when the shield is off on this machine. Never raises."""
    try:
        from src.shield import policy
        pol = policy.load()
    except Exception:
        return None
    if pol is None:
        return None
    return Link(escalate=pol.escalate_on_injection, relax=pol.relax_when_clean)


def flags(level: str | None) -> tuple[bool, bool]:
    """(hot, unclean) for one source the shield screened at `level` (None: not screened)."""
    hot = level in HOT
    return hot, level != "clean"


def heat(state: dict) -> str:
    """none (not tainted), hot, cold or warm. A state written before the shield existed is warm."""
    if not state.get("tainted"):
        return "none"
    if state.get("hot"):
        return "hot"
    if state.get("unclean") is False:
        return "cold"
    return "warm"


def flagged(state: dict) -> dict | None:
    """
    The first source this session read in which the shield found injected
    instructions, or None (the session went hot on a read past the 20-source
    cap, or its state is the bare taint marker).
    """
    for source in state.get("sources") or ():
        if isinstance(source, dict) and source.get("screen") in HOT:
            return source
    return None


def adjust(decision: str, enforce: bool, operation: str, state: dict, link: Link | None):
    """
    A taint rule's (decision, enforce) after the session's heat, and a note for
    the reason. decision "relaxed" means let the call run (and record that).
    """
    if link is None or decision == "allow":
        return decision, enforce, ""
    level = heat(state)
    if level == "hot" and link.escalate:
        return "deny", True, ESCALATED
    if level == "cold" and link.relax and operation in RELAXABLE:
        return "relaxed", enforce, ", which the shield screened and found clean"
    return decision, enforce, ""

