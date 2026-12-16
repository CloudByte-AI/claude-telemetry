"""Consume exact human commands before prompt storage; classify tagged pastes.

Runs on every prompt, so an ordinary one (not a `#` command, no tagged paste)
returns before the profile, the detector or the state store is imported.
"""
import logging
import re

# The desktop app closes a paste with its id repeated: </pasted_content id="9f30">.
_PASTED = re.compile(r"<pasted_content[^>]*>(.*?)</pasted_content[^>]*>", re.I | re.S)
_PASTE_START = re.compile(r"<pasted_content", re.I)


def load_profile():
    from .config import load_profile as _load_profile
    return _load_profile()


def scan(text: str):
    from .detector import scan as _scan
    return _scan(text)


def _untrust_argument(text: str):
    """The server named by `#cloudbyte-untrust <server|all>` (the whole prompt), or None."""
    from .trust import UNTRUST_COMMAND
    stripped = text.strip()
    if stripped != UNTRUST_COMMAND and not stripped.startswith(UNTRUST_COMMAND + " "):
        return None
    return stripped[len(UNTRUST_COMMAND):].strip()


def _untrust(name: str) -> str:
    """Forget an approved source (trust.py). Never raises."""
    try:
        from . import trust
        if not name:
            listed = ", ".join(sorted(trust.servers())) or "none"
            return f"CloudByte injection defence: name a server, or all. Trusted MCP servers: {listed}."
        gone = trust.remove(name)
        if not gone:
            return f"CloudByte injection defence: {name} is not a trusted MCP server."
        return ("CloudByte injection defence: no longer trusted: " + ", ".join(gone)
                + ". Their results taint sessions again and their actions ask again.")
    except Exception as exc:
        logging.getLogger(__name__).warning("injection defence untrust failed: %s", exc)
        return "CloudByte injection defence: could not update the trusted sources; the command was consumed."


def _blocked(message, platform):
    if platform == "cursor":
        return {"continue": False, "user_message": message}
    return {"decision": "block", "suppressOriginalPrompt": True, "reason": message}


def handle_prompt(payload: dict, text: str, platform="claude_code") -> dict | None:
    # Every command starts with `#` (config.parse_profile insists), and only a
    # tagged paste is scanned: anything else has nothing to do here.
    if not isinstance(text, str) or not (text.startswith("#") or _PASTE_START.search(text)):
        return None
    untrust = _untrust_argument(text)
    if untrust is not None:
        return _blocked(_untrust(untrust), platform)
    commands = ("#cloudbyte-clear", "#cloudbyte-status")
    try:
        cfg = load_profile()
        commands += tuple(cfg.commands.values())
        return _handle_prompt(payload, text, platform, cfg)
    except Exception as exc:
        logging.getLogger(__name__).warning("prompt provenance failed; other prompt checks continue: %s", exc)
        if text in commands:
            return _blocked("CloudByte injection defence: the command could not run and was consumed.", platform)
        return None


def _handle_prompt(payload: dict, text: str, platform, cfg) -> dict | None:
    from src.guardrails.toolcall import KIND_OTHER, ToolCall
    from . import events
    from .state import StateStore
    if platform == "cursor":
        # The Cursor gate and post hooks key the session by conversation_id;
        # a session_id Cursor may also send must not name a different file.
        session = payload.get("conversation_id") or payload.get("session_id")
    else:
        session = payload.get("session_id") or payload.get("sessionId") or payload.get("conversation_id")
    command = next((name for name, value in cfg.commands.items() if text == value), None)
    call = ToolCall.build(platform=platform, kind=KIND_OTHER, tool_name="UserPromptSubmit",
                          hook_event="UserPromptSubmit", session_id=session,
                          cwd=payload.get("cwd"), prompt_id=payload.get("prompt_id") or payload.get("generation_id"))
    if command:
        try:
            store = StateStore()
            if command == "clear":
                try:
                    previous = store.get(session)
                except Exception as exc:
                    # Unreadable state must not stop the developer lifting the taint.
                    logging.getLogger(__name__).warning("session state unreadable; clearing anyway: %s", exc)
                    previous = {"sources": []}
                state = store.clear(session)
                try:
                    # The developer vouches for the session, and for what it wrote.
                    from . import files
                    files.clear_session(session)
                except Exception as exc:
                    logging.getLogger(__name__).warning("could not lift the cleared session's file marks: %s", exc)
                # Preserve the previous source on the clear event for attribution.
                events.record(call, {**state, "sources": previous["sources"]}, "session.clear", "Session taint cleared by the developer")
                message = "CloudByte injection defence: session taint cleared."
            else:
                state = store.get(session)
                sources = ", ".join(dict.fromkeys(s["channel"] for s in state["sources"]))
                from . import trust
                trusted = ", ".join(sorted(trust.servers())) or "none"
                message = (f"CloudByte injection defence: mode {cfg.mode}; session "
                           + (f"tainted by {sources}" if state["tainted"] else "untainted")
                           + f". Type {cfg.commands['clear']} to lift the taint."
                           + f" Trusted MCP servers: {trusted} ({trust.UNTRUST_COMMAND} <server|all> to forget).")
        except Exception as exc:
            logging.getLogger(__name__).warning("injection defence command failed: %s", exc)
            message = "CloudByte injection defence: could not read or update session state; the command was consumed."
        return _blocked(message, platform)
    if cfg.mode == "off" or not cfg.untrusted["suspicious_paste"] or not session:
        return None
    # Only client-tagged pastes count. A human directly typing these words is
    # not a third-party channel, and mentioning a command cannot execute it.
    findings = []
    remaining = 200_000
    for match in _PASTED.finditer(text):
        chunk = match.group(1)[:remaining].encode("utf-8")[:remaining]
        findings.extend(scan(chunk.decode("utf-8", errors="ignore")))
        remaining -= len(chunk)
        if remaining <= 0:
            break
    if any(f.severity == "high" for f in findings):
        state = StateStore().taint(session, {"channel": "human:pasted", "tool": "UserPromptSubmit", "trust": "untrusted"})
        events.record(call, state, "session.taint" if state["_first_taint"] else "content.injection",
                      "Possible injected instructions in pasted content",
                      ({"rule": f.rule, "severity": f.severity} for f in findings))
    return None
