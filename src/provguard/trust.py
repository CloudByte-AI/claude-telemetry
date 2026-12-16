"""
Sources the developer trusted by approving them.

When the injection defence asks before an MCP call (pg.mcp, in a tainted
session) and the developer approves it, the server is remembered as trusted,
on this machine, for every session after:

  - what it returns no longer taints a session (channels._mcp), and
  - its actions no longer ask (gate._first drops pg.mcp's match for it).

How an approval is known, as for Guardrails' remembered approvals
(src/guardrails/approvals.py): Claude Code reports no "the user said yes".
PreToolUse stages the server on the call's pending plan (pending.py) when the
ask is shown; the tool then runs and its PostToolUse settles the plan, which
adds the server here. A rejected ask never runs, so nothing is added. Cursor
shows no prompt for an ask (it blocks instead), so it never adds one, but it
honours the list.

What trust does not change: a session already tainted by another source stays
tainted, and its other rules still apply; the shield still screens the
server's output, and a finding at injection or worse still taints the session
(escalate_on_injection), trusted or not.

    ~/.cloudbyte/provguard/trusted-sources.json
    {"mcp_servers": {"<server>": {"approved_at": <epoch s>, "tool": "<tool approved>"}}}

The folder is under provguard's self-protection, so an agent cannot trust a
server for itself. #cloudbyte-status lists the trusted servers;
#cloudbyte-untrust <server> (or `all`) forgets them.
"""
from __future__ import annotations

import json
import os
import tempfile
import time

FILE = "trusted-sources.json"
UNTRUST_COMMAND = "#cloudbyte-untrust"
_cache: dict = {"stamp": None, "servers": {}}


def _path() -> str:
    return os.path.join(os.path.expanduser("~"), ".cloudbyte", "provguard", FILE)


def key(server: str | None) -> str:
    """A server name as the plugin compares them (channels._server_key)."""
    return str(server or "").strip().removeprefix("mcp__").removesuffix("__").replace("-", "_").lower()


def servers() -> dict:
    """The trusted MCP servers, by key. Empty when none, or when the file cannot be read."""
    path = _path()
    try:
        stat = os.stat(path)
    except OSError:
        return {}
    stamp = (path, stat.st_mtime_ns, stat.st_size, getattr(stat, "st_ino", 0))
    if _cache["stamp"] != stamp:
        try:
            with open(path, encoding="utf-8") as stream:
                data = json.load(stream)
            found = data.get("mcp_servers") if isinstance(data, dict) else None
            found = {key(k): v for k, v in found.items() if key(k)} if isinstance(found, dict) else {}
        except (OSError, ValueError):
            found = {}
        _cache.update(stamp=stamp, servers=found)
    return _cache["servers"]


def is_trusted(server: str | None) -> bool:
    return bool(server) and key(server) in servers()


def _save(found: dict) -> None:
    path = _path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"mcp_servers": found}, stream, ensure_ascii=True, indent=1, sort_keys=True)
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except OSError:
            pass


def add(server: str, tool: str | None = None) -> None:
    k = key(server)
    if not k:
        return
    found = dict(servers())
    found[k] = {"approved_at": int(time.time()), "tool": tool}
    _save(found)


def remove(name: str) -> list[str]:
    """Forget a server, or every server for `all`. Returns what was forgotten."""
    found = dict(servers())
    gone = sorted(found) if name.strip().lower() == "all" else [k for k in found if k == key(name)]
    if gone:
        _save({k: v for k, v in found.items() if k not in gone})
    return gone


# -- an approval, from PreToolUse to PostToolUse -------------------------------------

def _asked_by_provguard(decision) -> bool:
    parts = (decision,) + tuple(getattr(decision, "module_decisions", ()) or ())
    return any(getattr(d, "module", None) == "provguard" and getattr(d, "action", None) == "ask" for d in parts)


def stage_if_asked(decision, call) -> bool:
    """
    For an ask the user is shown on an MCP call, where provguard is one of the
    modules asking: stage the server, so the post hook trusts it if the tool runs.
    Never raises.
    """
    try:
        if getattr(decision, "action", None) != "ask" or not getattr(decision, "prompted", True):
            return False
        server = getattr(call, "mcp_server", None)
        if not server or not _asked_by_provguard(decision):
            return False
        from .pending import stage
        return stage(call.tool_use_id, call.session_id or "", trust=[f"{key(server)}\t{call.tool_name or ''}"])
    except Exception:
        return False
