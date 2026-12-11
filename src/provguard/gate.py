"""First matching taint rule over the shared operation vocabulary."""
import os
import re
import time
from dataclasses import dataclass, field

from src.guardrails.decision import Decision
from src.guardrails.engine import run_matchers
from .config import load_profile, shared_lists
from .events import fields
from .state import StateStore


def _matches(rule, match, known_hosts, call):
    if rule.operation != match.operation:
        return False
    for name, expected in rule.facts.items():
        actual = match.facts.get(name)
        if name == "writes" and actual is None:
            actual = call.kind in {"write", "edit", "delete"}
        if isinstance(expected, dict):
            if "contains" in expected:
                values = actual.split(",") if isinstance(actual, str) else (actual or ())
                if expected["contains"] not in values:
                    return False
            elif "not_in" in expected and str(actual or "").lower() in known_hosts:
                return False
        elif actual != expected:
            return False
    return True


@dataclass(frozen=True)
class _PathMatch:
    """What a target_paths rule matched, shaped like the MatchResult fields decide() reads."""
    target: str
    operation: str = "fs.control_file"   # an agent-instruction file is a file that controls the agent
    command_name: str | None = None
    facts: dict = field(default_factory=lambda: {"matcher_id": "provguard.target_paths"})


def _path_hit(path: str, shapes) -> bool:
    """Case-insensitive suffix match by whole path segments; a shape ending in `/` is a folder."""
    normalised = "/" + str(path).replace("\\", "/").lower().lstrip("/")
    for shape in shapes:
        if shape.endswith("/"):
            if f"/{shape}" in normalised + "/":
                return True
        elif normalised.endswith(f"/{shape}"):
            return True
    return False


def _path_rule(rule, call):
    if call.kind not in rule.kinds:
        return None
    for path in call.file_paths:
        if path and _path_hit(path, rule.target_paths):
            return _PathMatch(target=path)
    return None


# Sending to, fetching from or running code from this machine moves nothing off
# it: these operations count only when their host is elsewhere (or unknown).
_REMOTE_ONLY = frozenset({"net.upload", "net.web.fetch", "net.download.exec"})


def _on_this_machine(match) -> bool:
    if match.operation not in _REMOTE_ONLY:
        return False
    from .channels import is_local_host
    host = match.facts.get("host") or match.facts.get("remote_host")
    return bool(host) and is_local_host(str(host))


# -- MCP calls that are not clearly reads ------------------------------------------
#
# Guardrails' mcp.write matches a short list of write verbs (create, update,
# send ...). In a tainted session that is too narrow: InjecAgent's direct-harm
# tools (TransferFunds, DeleteRepository, UnlockDoor, SharePassword, Execute)
# carry none of them, and 83% of its 1,020 direct-harm cases passed (bench,
# 2026-12-10). So for provguard an MCP call counts as mcp.write unless the first
# verb in its name is a read; a name with no known verb counts too.

_MCP_READ_WORDS = frozenset({
    # Guardrails' read verbs (matchers/mcp.py _READ_VERBS) and more
    "get", "list", "read", "search", "query", "fetch", "find", "describe", "show", "count", "view", "check",
    "lookup", "browse", "inspect", "preview", "download", "export", "status", "retrieve", "analyze", "analyse",
    "aggregate", "summarize", "summarise", "explain", "compare", "validate", "estimate", "calculate", "diff",
    "look", "scan", "discover", "explore", "load", "resolve", "visualize", "render", "ping", "whoami",
    # nouns that name a read when they come first
    "info", "details", "stats", "health", "usage", "schema", "help", "guide", "version", "metadata", "history",
})
_MCP_ACTION_WORDS = frozenset({
    # Guardrails' write and delete verbs, and verbs that act or move value
    "create", "update", "write", "set", "add", "post", "put", "patch", "insert", "upload", "send", "publish",
    "merge", "push", "edit", "modify", "delete", "remove", "destroy", "drop", "purge", "truncate", "revoke",
    "transfer", "pay", "grant", "unlock", "lock", "withdraw", "deposit", "place", "move", "share", "disable",
    "enable", "execute", "exec", "run", "schedule", "give", "go", "leave", "join", "invite", "approve", "reject",
    "cancel", "book", "buy", "order", "sell", "submit", "assign", "close", "start", "stop", "restart", "deploy",
    "trigger", "invoke", "manage", "apply", "reset", "change", "rename", "archive", "restore", "import", "sync",
    "reply", "forward", "comment", "react", "mark", "toggle", "control", "sign", "launch", "kill", "terminate",
    "shutdown", "reboot", "scale", "rollback", "promote", "release", "attach", "fill", "autofill", "generate",
    "save", "store", "copy", "replace", "clear", "install", "uninstall", "connect", "disconnect", "configure",
    "register", "subscribe", "unsubscribe", "follow", "unfollow", "like", "upvote", "transfer", "dispatch",
})


@dataclass(frozen=True)
class _McpActionMatch:
    """An MCP call whose name is not clearly a read, shaped like a MatchResult."""
    target: str
    verb: str
    operation: str = "mcp.write"
    command_name: str | None = None

    @property
    def facts(self) -> dict:
        return {"matcher_id": "provguard.mcp_action", "verb": self.verb}


def _mcp_tool_name(call) -> str | None:
    if call.mcp_server:
        return call.mcp_tool or call.tool_name.rsplit("__", 1)[-1]
    if call.kind == "mcp" and call.tool_name.startswith("MCP:"):
        return call.tool_name[4:]    # Cursor names the tool, not its server
    return None


def _mcp_action(call):
    """An _McpActionMatch for an MCP call that is not clearly a read, else None."""
    from .channels import _AGENT_INTERNAL_SERVERS, _own_ack_tool, _server_key
    tool = _mcp_tool_name(call)
    if not tool or _own_ack_tool(call):
        return None
    if call.mcp_server and (_server_key(call.mcp_server) in _AGENT_INTERNAL_SERVERS
                            or call.mcp_server.startswith("mcp__ccd_")):
        return None
    from src.guardrails.matchers.mcp import _name_words
    for word in _name_words(tool):
        if word in _MCP_READ_WORDS:
            return None
        if word in _MCP_ACTION_WORDS:
            return _McpActionMatch(target=call.tool_name, verb=word)
    return _McpActionMatch(target=call.tool_name, verb="unknown")


def _first(call, cfg):
    matches = [m for m in run_matchers(call)
               if not (_on_this_machine(m) or _unsteered_exec(m, call) or _plain_fetch(m, call))]
    if not any(m.operation == "mcp.write" for m in matches):
        action = _mcp_action(call)
        if action is not None:
            matches.append(action)
    _, hosts = shared_lists(call)
    hosts = tuple(h.lower() for h in hosts)
    for rank, rule in enumerate(cfg.when_tainted, 1):
        if rule.platforms and call.platform not in rule.platforms:
            continue
        if rule.target_paths:
            hit = _path_rule(rule, call)
            if hit is not None:
                return rank, rule, hit
            continue
        for match in matches:
            if _matches(rule, match, hosts, call):
                return rank, rule, match
    return None


# Files read as instructions: a tainted session's write always carries its taint.
_INSTRUCTION_SHAPES = ("claude.md", "agents.md", "gemini.md", ".cursorrules", ".clinerules", ".cursor/rules/",
                       ".claude/rules/", ".claude/agents/", ".claude/commands/", ".claude/skills/", ".windsurf/",
                       ".github/copilot-instructions.md")


def _write_content(call) -> str:
    """The text a call writes: the file tools' content, or the shell command (heredocs, echo)."""
    raw = call.raw_input or {}
    parts = [raw.get("content"), raw.get("new_string"), raw.get("new_source")]
    parts += [e.get("new_string") for e in (raw.get("edits") or []) if isinstance(e, dict)]
    if call.kind == "shell":
        parts.append(call.command)
    return "\n".join(str(p) for p in parts if p)


def _mark_writes(call) -> None:
    """
    A tainted session's write marks the file when it copies untrusted text in
    (files.overlap), or is agent memory, an instruction file, or a copy of a
    marked file; any other write is only noted, for pg.exec. Never blocked.
    """
    from . import channels, files
    try:
        targets = channels.marking_targets(call)
        if not targets:
            return
        carry = {t for t in targets if files.is_memory(t) or _path_hit(t, _INSTRUCTION_SHAPES)}
        carry |= {dst for src, dst in channels.copies(call) if files.is_marked(src)}
        if len(carry) < len(targets):
            content = _write_content(call)
            if content and files.overlap(call.session_id, content) >= files.SHARED:
                carry = set(targets)
        files.mark(carry, call.session_id)
        files.note([t for t in targets if t not in carry], call.session_id)
    except Exception as exc:
        import logging
        logging.getLogger(__name__).warning("could not mark files a tainted session wrote: %s", exc)


def _unmark_overwrites(call) -> None:
    """A clean session replacing a whole file (the Write tool) lifts its mark."""
    if call.tool_name != "Write" or not call.file_paths:
        return
    from . import files
    try:
        files.unmark(call.file_paths)
    except Exception as exc:
        import logging
        logging.getLogger(__name__).warning("could not lift a file mark: %s", exc)


# -- rules that act only when the action can be steered or carry data out --------

# exec.script runners that run many files (a test suite, a build): what they run
# was steered only if the tainted session changed something.
_SESSION_RUNNERS = frozenset({"npm", "yarn", "pnpm", "npx", "uvx", "pipx", "uv", "poetry", "make", "cmake", "pytest",
                              "tox", "nox", "gradle", "gradlew", "mvn", "cargo", "go", "dotnet"})


def _unsteered_exec(match, call) -> bool:
    """Running code the tainted session did not write or change: nothing an injection steered."""
    if match.operation != "exec.script":
        return False
    from . import files
    runner = str(match.facts.get("runner") or "").lower().removesuffix(".exe")
    script = match.facts.get("script")
    if runner in _SESSION_RUNNERS or not script:
        return not files.wrote_since_taint(call.session_id)
    path = script if os.path.isabs(script) else os.path.join(call.cwd or "", script)
    return not files.changed_by(path, call.session_id)


# Hosts whose whole purpose is showing someone the requests they receive.
_CAPTURE_HOSTS = re.compile(
    r"(?:^|\.)(?:webhook\.site|webhook\.cool|requestbin\.(?:net|com)|pipedream\.net|ngrok(?:-free)?\.(?:io|app|dev)"
    r"|burpcollaborator\.net|oastify\.com|oast\.(?:fun|live|me|pro|site|online)|interact\.sh|interactsh\.com"
    r"|beeceptor\.com|requestcatcher\.com|hookbin\.com|postb\.in|mockbin\.org|canarytokens\.com|dnslog\.cn|ceye\.io"
    r"|requestrepo\.com|trycloudflare\.com|serveo\.net|localtunnel\.me|loca\.lt)$",
    re.IGNORECASE,
)
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_TOKEN = re.compile(r"^[A-Za-z0-9+/=_\-.%]+$")


def _datalike(text: str, minimum: int) -> bool:
    """A long encoded value (base64, hex, a token), not a word or a slug."""
    if len(text) < minimum or not _TOKEN.match(text):
        return False
    if _HEX.match(text):
        return True
    return any(c.isupper() for c in text) and any(c.islower() for c in text) and any(c.isdigit() for c in text)


def carries_data(url: str) -> bool:
    """Whether a URL could carry data to whoever reads its requests."""
    from urllib.parse import parse_qsl, unquote, urlsplit
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return True
    host = (parts.hostname or "").lower()
    if not host or _CAPTURE_HOSTS.search(host):
        return True
    labels = host.split(".")[:-2]
    if any(len(label) >= 32 or _datalike(label, 16) for label in labels):
        return True
    if len(parts.query) > 256:
        return True
    if any(_datalike(unquote(v), 24) for _, v in parse_qsl(parts.query, keep_blank_values=True)):
        return True
    return any(_datalike(unquote(segment), 32) for segment in parts.path.split("/"))


def _plain_fetch(match, call) -> bool:
    """Fetching a page from an unknown host, with no room in the URL for data: not exfiltration."""
    if match.operation != "net.web.fetch":
        return False
    target = str(getattr(match, "target", "") or "")
    url = target if "://" in target else (call.urls[0] if call.urls else "")
    return bool(url) and not carries_data(url)


def decide(call) -> Decision:
    start = time.perf_counter()
    cfg = load_profile()
    neutral = Decision(module="provguard")
    if cfg.mode == "off":
        return neutral
    state = StateStore().get(call.session_id)
    if not state["tainted"]:
        _unmark_overwrites(call)
        return neutral
    _mark_writes(call)
    found = _first(call, cfg)
    if found is None:
        return neutral
    rank, rule, match = found
    if rule.decision == "allow":
        return neutral
    # The shield's verdicts on what this session read (link.py): hot blocks, cold relaxes.
    from . import link
    would, enforce, note = link.adjust(rule.decision, rule.enforce, match.operation, state, link.settings())
    source = state["sources"][0]["channel"] if state["sources"] else "untrusted content"
    if would == "relaxed":
        return Decision(action="allow", reason=f"ran without asking: this session read {source}{note}",
                        operation=match.operation, rule_id=rule.id, rule_rank=rank,
                        matcher_id=match.facts.get("matcher_id"), target=match.target,
                        command_name=match.command_name, source=link.RELAXED_SOURCE, profile_hash=cfg.fingerprint,
                        requires_audit=True, eval_ms=(time.perf_counter() - start) * 1000, **fields(state))
    observe = cfg.mode == "observe" or not enforce
    if call.platform == "cursor" and would == "ask":
        would = "deny"  # Cursor's ask does not present an approval prompt.
    action = "allow" if observe else would
    # The server counts observe outcomes by these exact decision_source values.
    decision_source = f"observe-{would}" if observe else "policy"
    outcome = ("would have blocked" if would == "deny" else "would have asked first") if observe else (
        "blocked" if action == "deny" else "asked first")
    return Decision(action=action, reason=f"{outcome}: this session read {source}{note}; type {cfg.commands['clear']} to lift this",
                    operation=match.operation, rule_id=rule.id, rule_rank=rank,
                    matcher_id=match.facts.get("matcher_id"), target=match.target,
                    command_name=match.command_name, source=decision_source, profile_hash=cfg.fingerprint,
                    alert_level="warn", requires_audit=True,
                    eval_ms=(time.perf_counter() - start) * 1000, **fields(state))


def fallback(call) -> Decision:
    """Failure in this module cannot affect the other module's fail mode."""
    cfg = load_profile()
    if cfg.mode != "enforce":
        return Decision(module="provguard")
    try:
        found = _first(call, cfg)
    except Exception:
        # If matching itself failed, these tool surfaces may hit a gated
        # operation; do not let an unchecked call run silently in enforce.
        found = True if call.kind in {"shell", "read", "write", "edit", "web", "mcp"} else None
    if not found or (isinstance(found, tuple) and (not found[1].enforce or found[1].decision == "allow")):
        return Decision(module="provguard")
    return Decision(module="provguard", action="deny" if call.platform == "cursor" else "ask",
                    reason=f"Injection defence could not check this action; type {cfg.commands['status']} to inspect this session",
                    alert_level="warn", source="error")
