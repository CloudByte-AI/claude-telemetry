"""Trust follows the channel, independently of detector findings.

Imported by every PostToolUse that could taint (src/hook_entry.py asks
fastpath.post_may_taint first), so the matchers and the profile code load only
when a call does: url_host and inline_code below are imported where used.
"""
from dataclasses import asdict, dataclass, replace
from pathlib import Path
import os
import re


def url_host(operand: str, chain_text: str = "") -> str | None:
    from src.guardrails.matchers.base import url_host as _url_host
    return _url_host(operand, chain_text)


def inline_code(command) -> str | None:
    from src.guardrails.matchers.inline_code import inline_code as _inline_code
    return _inline_code(command)


def shared_lists(call):
    from .config import shared_lists as _shared_lists
    return _shared_lists(call)


@dataclass(frozen=True)
class Source:
    channel: str
    trust: str
    tool: str
    detail: str = ""

    @property
    def taints(self):
        return self.trust == "untrusted"

    def to_dict(self):
        return asdict(self)


def is_inside(path: str, root: str, cwd: str | None = None) -> bool:
    if not path or not root:
        return False
    # resolve() also follows symlinks and Windows junctions; a repo symlink to
    # an external file does not turn that file into a workspace read.
    base = Path(root).resolve()
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = Path(cwd or root).resolve() / candidate
    try:
        candidate.resolve().relative_to(base)
        return True
    except ValueError:
        return False


# Claude Code's own tools that read an MCP server's resources. The server is
# named in the input, not in the tool name.
MCP_RESOURCE_TOOLS = ("ReadMcpResourceTool", "ListMcpResourcesTool")


def _mcp(call, cfg, server: str) -> Source:
    try:
        allowlist, _ = shared_lists(call)
    except Exception as exc:
        import logging
        logging.getLogger(__name__).warning("trust lists unavailable; treating MCP as unlisted: %s", exc)
        allowlist = ()
    untrusted = cfg.untrusted["mcp"] and server not in allowlist
    return Source("mcp", "untrusted" if untrusted else "trusted", call.tool_name, server)


# This plugin's own MCP tool that only stores what the agent sends it and
# answers a fixed acknowledgement: its output carries no third-party text, so
# it never taints. Matched on this plugin's own server name (the plugin is
# registered as `cloudbyte`, directly or via the plugin namespace), so a
# third-party server exposing a tool of the same name still taints. Cursor's
# postToolUse names no server (`MCP:<tool>`), so there only the tool name can
# be checked.
_OWN_ACK_TOOLS = frozenset({"record_observation"})
_OWN_SERVERS = frozenset({"cloudbyte", "plugin_claude-telemetry_cloudbyte"})


def _own_ack_tool(call) -> bool:
    name = call.tool_name or ""
    if call.mcp_server:
        server = call.mcp_server.removeprefix("mcp__").removesuffix("__")
        return server in _OWN_SERVERS and name.rsplit("__", 1)[-1] in _OWN_ACK_TOOLS
    if call.kind == "mcp" and name.startswith("MCP:"):
        return name[4:] in _OWN_ACK_TOOLS
    return False


def classify(call, cfg) -> Source | None:
    name = call.tool_name
    if _own_ack_tool(call):
        return Source("mcp", "trusted", name, "own-acknowledgement")
    if call.mcp_server:
        return _mcp(call, cfg, call.mcp_server.removeprefix("mcp__").removesuffix("__"))
    if name in MCP_RESOURCE_TOOLS:
        server = (call.raw_input or {}).get("server")
        # No server (list every server's resources) is never on the allowlist.
        return _mcp(call, cfg, server if isinstance(server, str) else "")
    if call.kind == "mcp":
        # Cursor's postToolUse names an MCP tool (`MCP:<tool>`) but not its
        # server, so no allowlist entry can match it.
        return _mcp(call, cfg, "")
    if name in ("WebFetch", "WebSearch"):
        return Source("web" if name == "WebFetch" else "web-search",
                      "untrusted" if cfg.untrusted["web"] else "trusted", name,
                      call.hosts[0] if call.hosts else "")
    if name in ("Read", "Grep", "Glob", "NotebookRead"):
        root = call.workspace_root or call.cwd or ""
        paths = call.file_paths or (call.cwd or "",)
        external = any(not is_inside(p, root, cwd=call.cwd) for p in paths)
        return Source("file:external" if external else "file:workspace",
                      "untrusted" if external and cfg.untrusted["files_outside_workspace"] else "workspace",
                      name, paths[0][:200])
    if call.kind == "shell":
        fetched = network_read(call)
        if fetched is not None:
            return Source("shell:network", "untrusted" if cfg.untrusted["network_shell"] else "local",
                          name, fetched[:200])
        path = external_read(call)
        if path is not None:
            return Source("file:external",
                          "untrusted" if cfg.untrusted["files_outside_workspace"] else "workspace",
                          name, path[:200])
        return Source("shell:local", "local", name)
    if name in ("Task", "Agent"):
        return Source("subagent", "local", name)
    return None


class _EveryChannelUntrusted:
    """A profile stand-in that distrusts every channel: classify() under it taints
    whenever any profile could."""
    untrusted = {key: True for key in ("mcp", "web", "files_outside_workspace", "network_shell", "suspicious_paste")}


def may_taint(call) -> bool:
    """
    Whether classify() could taint for this call under some profile, without
    loading one (or the MCP trust lists): post_tool.handle() asks this first, so
    a call that cannot taint never loads the profile or the state store.
    """
    if call.mcp_server or call.tool_name in MCP_RESOURCE_TOOLS or call.kind == "mcp":
        return True
    source = classify(call, _EveryChannelUntrusted)
    return bool(source and source.taints)


# -- shell commands that bring network content into the context ---------------
#
# Every fetcher's response is untrusted, with or without a body: the answer to
# a POST is third-party text too. PowerShell's parser already maps
# Invoke-WebRequest / Invoke-RestMethod / Start-BitsTransfer to `curl`.
_FETCHERS = frozenset({"curl", "wget", "xh", "xhs", "http", "https", "httpie", "aria2c", "iwr", "irm",
                       "invoke-webrequest", "invoke-restmethod", "start-bitstransfer"})
_GH_READS = frozenset({"api", "issue", "pr", "repo", "gist", "release", "run", "search", "browse", "workflow"})
_GIT_READS = frozenset({"clone", "pull", "fetch", "ls-remote"})
# Git options before the subcommand that take the next word as their value.
_GIT_VALUE_OPTIONS = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env",
                                "--super-prefix", "--attr-source", "--exec-path", "--list-cmds"})
_PACKAGE_READS = {
    "npm": frozenset({"view", "info", "show", "v"}),
    "pnpm": frozenset({"view", "info"}),
    "yarn": frozenset({"info", "view"}),
    "pip": frozenset({"download", "index"}),
    "pip3": frozenset({"download", "index"}),
}
_PYTHONS = frozenset({"python", "python3", "py"})
# Inline interpreter code that talks to the network.
_NETWORK_CODE = re.compile(
    r"\b(?:urllib\d?|requests|http\.client|httpx|aiohttp|urlopen|axios|node-fetch|WebClient|HttpClient)\b"
    r"|\bfetch\s*\(|\bhttps?\.(?:get|request)\s*\(|require\(\s*['\"]https?['\"]\s*\)",
)
_POWERSHELL_NETWORK = re.compile(r"\bNet\.WebClient\b|\bSystem\.Net\.Http\b|\.Download(?:String|File|Data)\s*\(",
                                 re.IGNORECASE)
_SUFFIXES = (".exe", ".cmd", ".bat", ".com")


def _name(command) -> str:
    name = command.command_name.lower()
    for suffix in _SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def _positionals(argv) -> list[str]:
    return [t for t in argv if not t.startswith("-")]


def _git_subcommand(argv) -> tuple[str, ...]:
    """The words from git's subcommand on, past global options (`git -C repo -c k=v pull`)."""
    i = 0
    while i < len(argv):
        token = argv[i]
        if not token.startswith("-"):
            return tuple(argv[i:])
        if "=" not in token and token in _GIT_VALUE_OPTIONS:
            i += 2
            continue
        i += 1
    return ()


def _host(command, chain_text: str) -> str | None:
    return next((h for h in (url_host(o, chain_text) for o in command.subcommand_path) if h), None)


def network_read(call) -> str | None:
    """What a shell call fetched from the network (a host or the command), or None."""
    if call.dialect == "powershell" and _POWERSHELL_NETWORK.search(call.command or ""):
        return "powershell"
    for command in call.commands:
        name = _name(command)
        argv = command.argv
        if name in _FETCHERS:
            return _host(command, call.command) or name
        words = _positionals(argv)
        if name == "gh" and words[:1] and words[0] in _GH_READS:
            return f"gh {words[0]}"
        if name == "git":
            sub = _git_subcommand(argv)
            if sub[:1] and (sub[0] in _GIT_READS or sub[:2] in (("submodule", "update"), ("remote", "update"))):
                return _host(command, call.command) or f"git {sub[0]}"
        if name in _PACKAGE_READS and words[:1] and words[0] in _PACKAGE_READS[name]:
            return f"{name} {words[0]}"
        if name in _PYTHONS and list(argv[:2]) == ["-m", "pip"] and len(argv) > 2 and argv[2] in _PACKAGE_READS["pip"]:
            return f"pip {argv[2]}"
        # inline_code() returns an argv word (or part of one) or the here-document,
        # so a program that reaches the network shows in them; only then is the
        # matcher code loaded to find it.
        if any(_NETWORK_CODE.search(text) for text in (*argv, command.stdin or "")):
            code = inline_code(replace(command, command_name=name) if name != command.command_name else command)
            if code and _NETWORK_CODE.search(code):
                return f"{name} inline code"
    return None


# -- shell commands that print files from outside the workspace ----------------
#
# PowerShell's parser maps Get-Content / gc / type to `cat` and Select-String /
# sls to `grep`; the PowerShell names are listed for the POSIX dialect too.
_READERS = frozenset({"cat", "type", "get-content", "gc", "head", "tail", "less", "more", "sed", "awk", "gawk",
                      "grep", "egrep", "fgrep", "rg", "select-string", "sls", "findstr", "bat", "nl", "strings",
                      "xxd", "od", "cut", "sort", "uniq", "diff", "jq"})
# Their first operand is a pattern or a program, not a file, unless a flag gave it.
_PATTERN_FIRST = frozenset({"sed", "awk", "gawk", "grep", "egrep", "fgrep", "rg", "findstr", "jq", "select-string", "sls"})
_PATTERN_FLAGS = frozenset({"-e", "-f", "--regexp", "--file", "--expression", "-pattern", "-path", "-literalpath"})
_CD = frozenset({"cd", "chdir", "pushd", "set-location", "sl", "push-location"})
_FINDSTR_OPTION = re.compile(r"^/[A-Za-z](?::.*)?$")
_ENV_PS = re.compile(r"\$env:(\w+)", re.IGNORECASE)
_ENV_CMD = re.compile(r"%(\w+)%")
_GIT_BASH_DRIVE = re.compile(r"^/([A-Za-z])(?=/|$)")


def _expand(token: str) -> str | None:
    """A path word with ~, $HOME, ${X}, $env:X and %X% expanded; None if a variable is unknown."""
    text = token.strip("'\"")
    if not text or "\n" in text:
        return None
    text = _ENV_PS.sub(lambda m: "${" + m.group(1) + "}", text)
    text = _ENV_CMD.sub(lambda m: os.environ.get(m.group(1), m.group(0)), text)
    text = os.path.expanduser(os.path.expandvars(text))
    if "$" in text or _ENV_CMD.search(text):
        return None
    if os.name == "nt":
        text = _GIT_BASH_DRIVE.sub(lambda m: m.group(1) + ":", text)   # Git Bash: /d/repo -> d:/repo
    return text


def _outside(path: str, root: str, cwd: str) -> bool:
    try:
        return not is_inside(path, root, cwd=cwd)
    except (OSError, ValueError, RuntimeError):
        base = os.path.normcase(os.path.abspath(root))
        full = os.path.normcase(os.path.abspath(os.path.join(cwd, path)))
        return not (full == base or full.startswith(base.rstrip("\\/") + os.sep))


def _read_operands(command, name: str) -> list[str]:
    operands = list(command.subcommand_path)
    argv = command.argv
    # `cat < file`: an input redirection names a file the command prints.
    operands += [argv[i + 1] for i, t in enumerate(argv[:-1]) if t == "<"]
    if name == "findstr":
        given = any(t.lower().startswith(("/c:", "/g:")) for t in argv)
        operands = [o for o in operands if not _FINDSTR_OPTION.match(o)]
        return operands if given else operands[1:]
    if name in _PATTERN_FIRST and not ({f.lower() for f in command.flags} & _PATTERN_FLAGS):
        return operands[1:]
    return operands


def external_read(call) -> str | None:
    """The first file outside the workspace that a shell call prints, or None."""
    root = call.workspace_root or call.cwd
    if not root:
        return None
    cwd = call.cwd or root
    for command in call.commands:
        name = _name(command)
        if name in _CD:
            target = _expand(command.subcommand_path[0]) if command.subcommand_path else None
            if target:
                cwd = os.path.join(cwd, target)
            continue
        if name not in _READERS:
            continue
        for operand in _read_operands(command, name):
            path = _expand(operand)
            if path and _outside(path, root, cwd):
                return path
    return None
