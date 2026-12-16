"""Trust follows the channel, independently of detector findings.

Imported by every PostToolUse that could taint (src/hook_entry.py asks
fastpath.post_may_taint first), so the matchers and the profile code load only
when a call does: url_host and inline_code below are imported where used.
"""
from dataclasses import asdict, dataclass, replace
from pathlib import Path
import ipaddress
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


def split_mcp_tool_name(name: str):
    from src.guardrails.toolcall import split_mcp_tool_name as _split
    return _split(name)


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


# -- sources that carry no third-party text -------------------------------------
#
# Measured on recorded tool calls (2026-12-09): most tainted sessions had read
# nothing a third party wrote. These are the look-alikes, each kept narrow.

# Folders the agent itself writes and that belong to one session: Claude Code's
# temp folder (scratchpad, background-task output: <temp>/claude/... on Windows,
# /tmp/claude-<uid>/ elsewhere), its spilled tool results (named by session id,
# so another session's spill still taints), plan files, and Cursor's spilled
# tool output. Memory, transcripts, Cursor's mcps/ and terminals/ are not here:
# they outlive the session or hold text the agent did not write.
_AGENT_TEMP = re.compile(r"(?:^|/)(?:temp|tmp)/claude(?:-\d+)?/", re.IGNORECASE)
_AGENT_PLANS = re.compile(r"/\.(?:claude|cursor)/plans/", re.IGNORECASE)
# Cursor's spilled tool output, and the images the developer pastes into a chat.
_CURSOR_TOOL_OUTPUT = re.compile(r"/\.cursor/projects/[^/]+/(?:agent-tools|assets)/", re.IGNORECASE)
_CLAUDE_TOOL_RESULT = re.compile(r"/\.claude/projects/[^/]+/([^/]+)/tool-results/", re.IGNORECASE)
# Claude Code's memory files. They outlive the session: one a tainted session
# wrote is marked (files.mark, from the gate) and still taints its readers.
_CLAUDE_MEMORY = re.compile(r"/\.claude/projects/[^/]+/memory/", re.IGNORECASE)

# Someone else's code even inside a repository: installed packages.
# The developer's own configuration in their home folder (relative to it).
# Not caches, plugins or other sessions' transcripts: those stay untrusted.
_HOME_CONFIG = re.compile(
    r"^(?:\.aws/|\.azure/|\.kube/|\.config/|\.cloudbyte/|\.ssh/config$|\.gitconfig$|\.gitignore_global$"
    r"|\.(?:bash|zsh)rc$|\.(?:bash_)?profile$|\.zprofile$|\.zshenv$|\.npmrc$|\.yarnrc(?:\.yml)?$|\.pypirc$|\.netrc$"
    r"|\.docker/config\.json$|\.claude/settings[^/]*\.json$|\.claude/claude\.md$|\.claude\.json$"
    r"|\.cursor/[^/]+\.json$|\.gemini/settings\.json$|\.codex/config\.toml$)",
    re.IGNORECASE,
)
_DOWNLOADS = re.compile(r"/downloads/", re.IGNORECASE)


def _slashed(path: str) -> str:
    return str(path or "").replace("\\", "/")


def home_config(path: str) -> bool:
    """Whether `path` is one of the developer's own configuration files in their home folder."""
    try:
        real = os.path.realpath(os.path.expanduser(path))
        home = os.path.realpath(os.path.expanduser("~"))
        rel = os.path.relpath(real, home)
    except (OSError, ValueError):
        return False
    rel = rel.replace("\\", "/")
    return not rel.startswith("..") and bool(_HOME_CONFIG.match(rel))


def is_dependency(path: str) -> bool:
    """Whether `path` is inside an installed-package folder (node_modules, site-packages, vendor ...).
    One list, in fastpath, so the hook's pre-check and the classifier agree."""
    from .fastpath import is_dependency as listed
    return listed(path)


def in_git_worktree(path: str) -> bool:
    """
    Whether `path` is inside a git working tree on this machine: the developer's
    own code, as trusted as the workspace (itself a checkout). A repository at
    the home folder or a filesystem root (a dotfiles repo) does not count, and
    neither do Downloads or installed-package folders.
    """
    try:
        real = Path(os.path.realpath(os.path.expanduser(path)))
        home = Path(os.path.realpath(os.path.expanduser("~")))
    except (OSError, ValueError, RuntimeError):
        return False
    text = _slashed(str(real)) + "/"
    if _DOWNLOADS.search(text) or is_dependency(text):
        return False
    for folder in [real, *real.parents][:40]:
        if folder == home or folder.parent == folder:
            return False
        if _is_git_marker(folder / ".git"):
            return True
    return False


def _is_git_marker(marker: Path) -> bool:
    """A real repository: a `.git` folder holding HEAD, or a `.git` file pointing at one (`gitdir:`)."""
    try:
        if marker.is_dir():
            return (marker / "HEAD").is_file()
        if marker.is_file():
            with open(marker, "rb") as handle:
                return handle.read(8) == b"gitdir: "
    except OSError:
        pass
    return False


def agent_owned(path: str, session_id: str | None) -> bool:
    """Whether `path` is a file the agent wrote itself, in a folder tied to the agent."""
    if not path:
        return False
    try:
        real = os.path.realpath(os.path.expanduser(path))   # `..` and links resolved first
    except (OSError, ValueError):
        return False
    text = real.replace("\\", "/")
    if _AGENT_TEMP.search(text) or _AGENT_PLANS.search(text) or _CURSOR_TOOL_OUTPUT.search(text):
        return True
    if _CLAUDE_MEMORY.search(text):
        from .files import is_marked
        return not is_marked(real)      # unless a tainted session wrote it
    found = _CLAUDE_TOOL_RESULT.search(text)
    return bool(found and session_id and found.group(1) == session_id)


def trusted_path(path: str, cfg, cwd: str | None = None) -> bool:
    """Whether `path` is inside a folder the org policy lists in `trusted_paths`."""
    for entry in getattr(cfg, "trusted_paths", ()):
        root = _expand(entry)
        try:
            if root and is_inside(path, root, cwd=cwd):
                return True
        except (OSError, ValueError, RuntimeError):
            continue
    return False


def _local_file(path: str, call, cfg, cwd: str | None = None) -> bool:
    full = path if os.path.isabs(path) or path.startswith("~") or not cwd else os.path.join(cwd, path)
    if is_dependency(full):
        return False
    return (agent_owned(full, call.session_id) or trusted_path(path, cfg, cwd=cwd) or home_config(full)
            or in_git_worktree(full))


def is_local_host(host: str) -> bool:
    """
    This machine: localhost, *.localhost, loopback and unspecified addresses,
    and Docker's name for the host. Not the local network: a private address is
    someone else's machine (an intranet page anyone can edit, or another guest
    on the same network), so it still counts as remote.
    """
    text = (host or "").strip().lower()
    if text.startswith("["):
        text = text[1:].split("]", 1)[0]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    if text in ("localhost", "host.docker.internal") or text.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


# The agents' own built-in MCP servers: Claude desktop's turn and session tools
# and the VS Code extension's. They answer from the agent's own state, not from
# anyone else's text. Compared with `-` and `_` treated alike, as clients differ.
_AGENT_INTERNAL_SERVERS = frozenset({"ccd_turn", "ccd_session_mgmt", "claude_vscode"})


def _server_key(server: str) -> str:
    return server.removeprefix("mcp__").removesuffix("__").replace("-", "_")


# Claude Code's own tools that read an MCP server's resources. The server is
# named in the input, not in the tool name.
MCP_RESOURCE_TOOLS = ("ReadMcpResourceTool", "ListMcpResourcesTool")


def _allowlisted(allowlist, server: str, tool: str | None) -> bool:
    """
    Whether the Guardrails MCP allowlist trusts this server or tool. An entry
    names either a whole server (`github`, `mcp__github` or `mcp__github__`) or
    one of its tools (`mcp__github__get_repo`), which trusts that tool only.
    Server names compare as the plugin compares them elsewhere (_server_key).
    """
    if not server:
        return False
    server = _server_key(server)
    for entry in allowlist:
        entry = str(entry).strip()
        if not entry:
            continue
        if entry.startswith("mcp__"):
            entry_server, entry_tool = split_mcp_tool_name(entry)
        else:
            entry_server, entry_tool = entry, None
        if _server_key(entry_server or "") != server:
            continue
        if entry_tool is None or entry_tool == tool:
            return True
    return False


def _mcp(call, cfg, server: str, tool: str | None = None) -> Source:
    try:
        allowlist, _ = shared_lists(call)
    except Exception as exc:
        import logging
        logging.getLogger(__name__).warning("trust lists unavailable; treating MCP as unlisted: %s", exc)
        allowlist = ()
    untrusted = cfg.untrusted["mcp"] and not _allowlisted(allowlist, server, tool)
    if untrusted:
        from . import trust
        if trust.is_trusted(server):     # the developer approved it (trust.py)
            return Source("mcp", "trusted", call.tool_name, f"{server} (approved)")
    return Source("mcp", "untrusted" if untrusted else "trusted", call.tool_name, server)


# This plugin's own MCP tool that only stores what the agent sends it and
# answers a fixed acknowledgement: its output carries no third-party text, so
# it never taints. Matched on this plugin's own server name (the plugin is
# registered as `cloudbyte`, directly or via the plugin namespace), so a
# third-party server exposing a tool of the same name still taints. Cursor's
# postToolUse names no server (`MCP:<tool>`), so there only the tool name can
# be checked.
_OWN_ACK_TOOLS = frozenset({"record_observation"})
_OWN_SERVERS = frozenset({"cloudbyte", "plugin_claude_telemetry_cloudbyte"})


def _own_ack_tool(call) -> bool:
    name = call.tool_name or ""
    if call.mcp_server:
        return _server_key(call.mcp_server) in _OWN_SERVERS and name.rsplit("__", 1)[-1] in _OWN_ACK_TOOLS
    if call.kind == "mcp" and name.startswith("MCP:"):
        return name[4:] in _OWN_ACK_TOOLS
    return False


def classify(call, cfg, output=None) -> Source | None:
    """
    The channel a call read from. `output` is what the tool returned, when the
    caller has it (the post step): a folder Grep then carries a taint only for a
    marked file its output shows. Without it the answer is the cautious one.
    """
    name = call.tool_name
    if _own_ack_tool(call):
        return Source("mcp", "trusted", name, "own-acknowledgement")
    if call.mcp_server:
        if _server_key(call.mcp_server) in _AGENT_INTERNAL_SERVERS:
            return Source("mcp", "trusted", name, "agent-internal")
        return _mcp(call, cfg, call.mcp_server.removeprefix("mcp__").removesuffix("__"),
                    split_mcp_tool_name(name)[1])
    if name in MCP_RESOURCE_TOOLS:
        server = (call.raw_input or {}).get("server")
        # No server (list every server's resources) is never on the allowlist.
        return _mcp(call, cfg, server if isinstance(server, str) else "")
    if call.kind == "mcp":
        # Cursor's postToolUse names an MCP tool (`MCP:<tool>`) but not its
        # server, so no allowlist entry can match it.
        return _mcp(call, cfg, "")
    if name in ("WebFetch", "WebSearch"):
        if name == "WebFetch" and call.hosts and all(is_local_host(h) for h in call.hosts):
            return Source("web:local", "local", name, call.hosts[0])
        return Source("web" if name == "WebFetch" else "web-search",
                      "untrusted" if cfg.untrusted["web"] else "trusted", name,
                      call.hosts[0] if call.hosts else "")
    if name in ("Read", "Grep", "Glob", "NotebookRead"):
        root = call.workspace_root or call.cwd or ""
        paths = call.file_paths or (call.cwd or "",)
        # Glob prints names only; so does Grep outside content mode.
        reads_text = name != "Glob" and (name != "Grep" or _grep_prints_text(call))
        carried = _carried(paths, folder=name == "Grep", output=output, cwd=call.cwd or "") if reads_text else None
        if carried:
            return Source("file:carried", "untrusted", name, carried[:200])
        outside = [p for p in paths if not is_inside(p, root, cwd=call.cwd)]
        foreign = [p for p in outside if not _local_file(p, call, cfg, cwd=call.cwd)]
        # Installed packages are someone else's text wherever they sit. Glob
        # returns only file names, so only reads of their contents count.
        if name != "Glob":
            foreign += [p for p in paths if p not in foreign and is_dependency(p)]
        if foreign:
            return Source("file:external", "untrusted" if cfg.untrusted["files_outside_workspace"] else "workspace",
                          name, foreign[0][:200])
        if outside:
            return Source("file:local", "local", name, outside[0][:200])
        return Source("file:workspace", "workspace", name, paths[0][:200])
    if call.kind == "shell":
        fetched = network_read(call) or script_network(call)
        if fetched is not None:
            return Source("shell:network", "untrusted" if cfg.untrusted["network_shell"] else "local",
                          name, fetched[:200])
        carried = _carried_by_shell(call)
        if carried:
            return Source("file:carried", "untrusted", name, carried[:200])
        path = external_read(call, cfg)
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
    whenever any profile could. An instance can carry the org's trusted folders."""
    untrusted = {key: True for key in ("mcp", "web", "files_outside_workspace", "network_shell", "suspicious_paste")}

    def __init__(self, trusted_paths=()):
        self.trusted_paths = tuple(trusted_paths)


def is_local(call, trusted_paths=()) -> bool:
    """
    Whether this call's result is the developer's own content: the project, their
    other git repositories, the org's trusted folders, their own config, files the
    agent wrote for itself, this machine (localhost) and ordinary command output.
    Outside content is everything a profile could distrust (web, every MCP server,
    allowlisted or not, network commands, files outside the project, installed
    packages, files a tainted session wrote) and anything unrecognised.

    The content shield reads this: on the developer's own content it only warns,
    never removes text the agent may go on to edit, and its findings never taint
    the session (src/shield/hooks.py, src/provguard/link.py).
    """
    if call.mcp_server or call.tool_name in MCP_RESOURCE_TOOLS or call.kind == "mcp":
        return False
    source = classify(call, _EveryChannelUntrusted(trusted_paths))
    return source is not None and not source.taints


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
# `git pull`, `fetch` and `ls-remote` print refs and a diffstat, not prose; the
# files they bring in are read later as workspace files. A clone or submodule
# brings in a whole repository the session goes on to read.
_GIT_READS = frozenset({"clone"})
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


# Remote commands whose output is data someone else can write: logs, database
# rows, remote command output, object contents. Metadata and listing calls
# (`kubectl get`, `aws sts`, `describe-*`) are not here. Measured on recorded
# calls (2026-12-09), these never tainted before.
_KUBECTL_READS = frozenset({"logs", "exec", "attach", "cp", "debug"})
_KUBECTL_VALUE_OPTIONS = frozenset({
    "-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-s", "--server", "--token", "--as",
    "--as-group", "--request-timeout", "--certificate-authority", "--client-certificate", "--client-key",
    "--tls-server-name", "-v", "--v", "--cache-dir", "--profile", "--profile-output",
})
_AWS_READS = {
    "logs": frozenset({"tail", "get-log-events", "filter-log-events", "get-query-results", "start-live-tail"}),
    "ssm": frozenset({"get-command-invocation", "list-command-invocations"}),
    "s3api": frozenset({"get-object"}),
    "dynamodb": frozenset({"query", "scan", "get-item", "batch-get-item", "execute-statement"}),
    "athena": frozenset({"get-query-results"}),
    "sqs": frozenset({"receive-message"}),
    "lambda": frozenset({"invoke"}),
    "cognito-idp": frozenset({"list-users", "admin-get-user"}),
}
_AWS_VALUE_OPTIONS = frozenset({"--profile", "--region", "--output", "--endpoint-url", "--query", "--color",
                                "--ca-bundle", "--cli-read-timeout", "--cli-connect-timeout", "--cli-binary-format"})
_AZ_READS = frozenset({("vm", "run-command"), ("monitor", "log-analytics"), ("monitor", "app-insights"),
                       ("webapp", "log"), ("functionapp", "log"), ("containerapp", "logs"), ("spring", "app")})
_GCLOUD_READS = frozenset({("logging", "read"), ("logging", "tail"), ("compute", "ssh"), ("storage", "cat"),
                           ("sql", "connect")})
_SSH_VALUE_OPTIONS = frozenset("-i -p -o -l -J -F -E -L -R -D -b -c -m -O -S -W -w -B -e -I -Q".split())
_SCP_VALUE_OPTIONS = frozenset("-i -P -o -F -l -S -c -J -e".split())
_REMOTE_PATH = re.compile(r"^(?:[^@/\\:\s]+@)?([^/\\:\s]{2,}):")   # [user@]host:path, not C:\x
_DB_URI = re.compile(r"^(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://(?:[^@/]*@)?(\[[^\]]+\]|[^/:?,]+)", re.IGNORECASE)
_DB_HOST_OPTIONS = {"psql": ("-h", "--host"), "pg_dump": ("-h", "--host"), "mysql": ("-h", "--host"),
                    "mongosh": ("--host",), "mongo": ("--host",), "redis-cli": ("-h",), "sqlcmd": ("-S",)}


def _words(argv, value_options) -> list[str]:
    """Positional words before `--`, skipping each option and the value it takes."""
    out, i = [], 0
    while i < len(argv):
        token = argv[i]
        if token == "--":
            break
        if token.startswith("-"):
            i += 2 if ("=" not in token and token in value_options) else 1
            continue
        out.append(token)
        i += 1
    return out


def _db_host(name: str, argv) -> str | None:
    for i, token in enumerate(argv):
        found = _DB_URI.match(token.strip("'\""))
        if found:
            return found.group(1).strip("[]")
        for option in _DB_HOST_OPTIONS.get(name, ()):
            if token == option and i + 1 < len(argv):
                return argv[i + 1]
            if token.startswith(option + "=") or (len(option) == 2 and token.startswith(option) and len(token) > 2):
                return token[len(option):].lstrip("=")
    return None


def remote_data_read(name: str, argv) -> str | None:
    """What a remote data command reads (`kubectl logs`, `ssh host`), or None."""
    if name in ("kubectl", "oc"):
        words = _words(argv, _KUBECTL_VALUE_OPTIONS)
        if words[:1] and words[0] in _KUBECTL_READS:
            if words[0] != "cp" or any(":" in w for w in words[1:2]):
                return f"{name} {words[0]}"
        return None
    if name == "aws":
        words = _words(argv, _AWS_VALUE_OPTIONS)
        if words[:1] == ["s3"] and len(words) > 2 and words[1] in ("cp", "mv", "sync"):
            return "aws s3 read" if words[2].lower().startswith("s3://") else None
        if len(words) > 1 and words[1] in _AWS_READS.get(words[0], ()):
            return f"aws {words[0]} {words[1]}"
        return None
    if name in ("az", "gcloud"):
        lead = tuple(t for t in _take_leading(argv))[:2]
        return f"{name} {' '.join(lead)}" if lead in (_AZ_READS if name == "az" else _GCLOUD_READS) else None
    if name == "ssh":
        words = _words(argv, _SSH_VALUE_OPTIONS)
        if len(words) >= 2 and not is_local_host(words[0].rpartition("@")[2]):
            return f"ssh {words[0].rpartition('@')[2]}"
        return None
    if name in ("scp", "rsync"):
        words = _words(argv, _SCP_VALUE_OPTIONS)
        for source in words[:-1]:
            found = _REMOTE_PATH.match(source)
            if found and not is_local_host(found.group(1)):
                return f"{name} {found.group(1)}"
        return None
    if name in _DB_HOST_OPTIONS:
        host = _db_host(name, argv)
        if host and not is_local_host(host):
            return f"{name} {host}"
    return None


def _take_leading(argv):
    for token in argv:
        if token.startswith("-"):
            return
        yield token


_GIT_CLONE_VALUE_OPTIONS = frozenset({"-b", "--branch", "-o", "--origin", "--depth", "--reference", "-c", "--config",
                                      "--template", "-j", "--jobs", "--filter", "--separate-git-dir", "-u",
                                      "--upload-pack", "--shallow-since", "--shallow-exclude", "--bundle-uri"})
# npm view fields that are prose someone else wrote; any other field is versions,
# tags, dates or dependency names.
_PACKAGE_PROSE_FIELDS = frozenset({"description", "readme", "keywords", "author", "maintainers", "contributors",
                                   "homepage", "bugs", "repository", "funding", "deprecated"})


def _clones_a_local_path(args) -> bool:
    words = _words(args, _GIT_CLONE_VALUE_OPTIONS)
    if not words:
        return False
    source = words[0].strip("'\"")
    if source.lower().startswith("file://"):
        return True
    if "://" in source or _REMOTE_PATH.match(source):
        return False
    return source.startswith(("/", ".", "~")) or bool(re.match(r"^[A-Za-z]:[\\/]", source))


def _package_metadata_only(words) -> bool:
    fields = [w.lower().split(".", 1)[0] for w in words[2:]]
    return bool(fields) and not any(f in _PACKAGE_PROSE_FIELDS for f in fields)


_NULL_SINKS = frozenset({"/dev/null", "nul", "nul:"})
# curl options that print response text other than the body.
_CURL_SHOWS_TEXT = frozenset({"-i", "--include", "-v", "--verbose", "-D", "--dump-header", "--trace",
                              "--trace-ascii", "-I", "--head"})


def _discards_response(argv, hosts) -> bool:
    """`curl -o /dev/null -w '%{http_code}' URL`: one URL, its body thrown away, no headers shown."""
    if len(hosts) != 1 or any(t in _CURL_SHOWS_TEXT for t in argv):
        return False
    outputs = [argv[i + 1] for i, t in enumerate(argv[:-1]) if t in ("-o", "--output")]
    outputs += [t.split("=", 1)[1] for t in argv if t.startswith("--output=")]
    return bool(outputs) and all(o.strip("'\"").lower() in _NULL_SINKS for o in outputs)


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
            hosts = [h for h in (url_host(o, call.command) for o in command.subcommand_path) if h]
            if hosts and all(is_local_host(h) for h in hosts):
                continue    # a server on this machine: no third-party text
            if name == "curl" and _discards_response(argv, hosts):
                continue    # only the status line or timings are printed
            return hosts[0] if hosts else name
        remote = remote_data_read(name, argv)
        if remote:
            return remote
        words = _positionals(argv)
        if name == "gh" and words[:1] and words[0] in _GH_READS:
            return f"gh {words[0]}"
        if name == "git":
            sub = _git_subcommand(argv)
            if sub[:1] == ("clone",) and _clones_a_local_path(sub[1:]):
                continue    # a repository already on this machine
            if sub[:1] and (sub[0] in _GIT_READS or sub[:2] == ("submodule", "update")):
                return _host(command, call.command) or f"git {sub[0]}"
        if name in _PACKAGE_READS and words[:1] and words[0] in _PACKAGE_READS[name]:
            if _package_metadata_only(words):
                continue    # `npm view pkg version`: versions and tags, no prose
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
# grep and rg options that print file names, counts or nothing: no file text.
_GREPS = frozenset({"grep", "egrep", "fgrep", "rg"})
_GREP_NO_TEXT = frozenset({"-l", "-L", "-c", "-q", "--files-with-matches", "--files-without-match", "--count",
                           "--count-matches", "--quiet", "--files"})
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


_OUTPUT_REDIRECT = re.compile(r"^(?:\d*|&)(?:>>|>\||>)$")


# -- files that carry a taint (files.py) ------------------------------------------

_COPIERS = frozenset({"cp", "mv", "copy", "move", "copy-item", "move-item", "cpi", "mi", "install", "rsync"})


def marking_targets(call) -> list[str]:
    """The files a call writes: the file tools' paths, redirects, `tee`, fetcher output files, copy targets."""
    targets = list(call.file_paths) if call.kind in ("write", "edit") else []
    if call.kind == "shell" and call.commands:
        cwd = call.cwd or call.workspace_root or ""
        targets += sorted(_written_by(call, cwd))
        for command in call.commands:
            if _name(command) in _COPIERS:
                operands = [t for t in command.subcommand_path if not t.startswith("-")]
                if len(operands) >= 2:
                    path = _expand(operands[-1])
                    if path:
                        targets.append(_normal(path, cwd))
    return [t for t in targets if t]


def copies(call) -> list[tuple[str, str]]:
    """(source, destination) for each copy or move a shell call makes."""
    out = []
    if call.kind != "shell":
        return out
    cwd = call.cwd or call.workspace_root or ""
    for command in call.commands:
        if _name(command) in _COPIERS:
            operands = [_expand(t) for t in command.subcommand_path if not t.startswith("-")]
            operands = [o for o in operands if o]
            for source in operands[:-1]:
                out.append((_normal(source, cwd), _normal(operands[-1], cwd)))
    return out


def _grep_prints_text(call) -> bool:
    """Whether a Grep call's output holds file lines: only content mode does.
    files_with_matches (the default) and count print file names and numbers."""
    mode = (call.raw_input or {}).get("output_mode") if isinstance(call.raw_input, dict) else None
    return (mode or "files_with_matches") == "content"


def _carried(paths, folder: bool = False, output=None, cwd: str = "") -> str | None:
    """
    A marked file this read prints. A Grep over a folder prints lines from the
    files that match, not from every file in it: once its output is known, only a
    marked file named in that output counts (with no output, any marked file under
    the folder, so may_taint() stays a superset).
    """
    from . import files
    if not files.any_marks():
        return None
    for path in paths:
        if not path:
            continue
        if files.is_marked(path):
            return path
        if folder:
            if output is None:
                if files.marked_under(path):
                    return path
            else:
                named = files.marked_named_in(path, _text_of(output), cwd)
                if named:
                    return named
    return None


def _text_of(output) -> str:
    from .post_tool import flatten
    return output if isinstance(output, str) else flatten(output)


def _carried_by_shell(call) -> str | None:
    """A marked file that a shell call prints (by a reader command), anywhere."""
    from . import files
    if not files.any_marks():
        return None
    cwd = call.cwd or call.workspace_root or ""
    for command in call.commands:
        name = _name(command)
        if name in _CD:
            target = _expand(command.subcommand_path[0]) if command.subcommand_path else None
            if target:
                cwd = os.path.join(cwd, target)
            continue
        if name not in _READERS or (name in _GREPS and command.flags & _GREP_NO_TEXT):
            continue
        for operand in _read_operands(command, name):
            path = _expand(operand)
            if path and files.is_marked(os.path.join(cwd, path)):
                return path
    return None


# -- script files that reach the network or a remote store when run ---------------

_SCRIPT_INTERPRETERS = frozenset({"python", "python3", "python2", "py", "node", "deno", "bun", "tsx", "ts-node",
                                  "ruby", "perl", "php", "bash", "sh", "zsh", "dash", "pwsh", "powershell"})
_SCRIPT_FILE = re.compile(r"\.(?:py|js|mjs|cjs|ts|mts|sh|bash|zsh|ps1|rb|pl|php)$", re.IGNORECASE)
_SHELL_SCRIPT = re.compile(r"\.(?:sh|bash|zsh|ps1)$", re.IGNORECASE)
# Database and cloud clients: what they return is someone else's data.
_REMOTE_CLIENTS = re.compile(
    r"""(?:require\(\s*['"]|from\s+['"]|import\s+['"]?|from\s+)"""
    r"""(?:pg|mysql2?|mongodb|mongoose|redis|ioredis|psycopg2?|pymysql|mysql\.connector|sqlalchemy|asyncpg|motor"""
    r"""|pymongo|boto3|botocore|@aws-sdk/[\w-]+|aws-sdk|@azure/[\w-]+|azure\.[\w.]+|google\.cloud|@google-cloud/[\w-]+"""
    r"""|kubernetes|@kubernetes/[\w-]+|snowflake[\w.-]*|@prisma/client|knex|sequelize|typeorm|elasticsearch|@elastic/[\w-]+"""
    r"""|@octokit/[\w-]+|octokit|slack_sdk|@slack/[\w-]+|jira|atlassian|stripe|openai|anthropic)\b""",
    re.IGNORECASE,
)
_URL_LITERAL = re.compile(r"""https?://([^/\s'"`<>)]+)""", re.IGNORECASE)
_LOCAL_LITERAL = re.compile(r"\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0|host\.docker\.internal)\b", re.IGNORECASE)


def _script_files(call) -> list[str]:
    """The script files a shell call runs directly (`python x.py`, `./deploy.sh`), not a runner's."""
    out = []
    for command in call.commands:
        name = _name(command)
        typed = command.raw.split(None, 1)[0].strip("\"'") if command.raw else ""
        if name in _SCRIPT_INTERPRETERS:
            if any(f.lower() == "-m" for f in command.flags):
                continue
            words = [w for w in command.subcommand_path if not w.startswith("-")]
            if words and _SCRIPT_FILE.search(words[0]):
                out.append(words[0])
        elif _SCRIPT_FILE.search(typed) and ("/" in typed or "\\" in typed or typed.startswith(".")):
            out.append(typed)
    return out


def _reaches_network(text: str, shell_script: bool, powershell: bool) -> bool:
    if shell_script:
        from src.handlers.pre_tool_use import normalise
        inner = normalise({"tool_name": "PowerShell" if powershell else "Bash", "tool_input": {"command": text[:50_000]}})
        return network_read(inner) is not None
    hosts = [h.split(":")[0] for h in _URL_LITERAL.findall(text)]
    remote_hosts = [h for h in hosts if h and not is_local_host(h)]
    if _REMOTE_CLIENTS.search(text):
        # A client whose only named host is this machine is a local database.
        return bool(remote_hosts) or not _LOCAL_LITERAL.search(text)
    if _NETWORK_CODE.search(text):
        return bool(remote_hosts) or not hosts
    return False


def script_network(call) -> str | None:
    """A script file this call runs whose code reaches the network or a remote store."""
    cwd = call.cwd or call.workspace_root or ""
    for script in _script_files(call):
        path = _expand(script)
        if not path:
            continue
        full = path if os.path.isabs(path) else os.path.join(cwd, path)
        try:
            with open(full, "rb") as handle:
                text = handle.read(200_000).decode("utf-8", errors="ignore")
        except OSError:
            continue
        if _reaches_network(text, bool(_SHELL_SCRIPT.search(full)), full.lower().endswith(".ps1")):
            return f"script {os.path.basename(full)}"
    return None


def _normal(path: str, cwd: str) -> str:
    return os.path.normcase(os.path.normpath(os.path.join(cwd, path)))


def _written_by(call, cwd: str) -> set:
    """
    Files the same shell call writes: redirect targets, `tee` files and the
    fetchers' output files. What a fetcher saved was judged when it fetched
    (network_read); what a local command logged is local.
    """
    out = set()
    for command in call.commands:
        name = _name(command)
        argv = command.argv
        # Output redirects only: Command.redirects also lists `<` inputs.
        targets = [argv[i + 1] for i, t in enumerate(argv[:-1]) if _OUTPUT_REDIRECT.match(t)]
        targets += [t.lstrip("&>|") for t in argv if t.startswith(">") and len(t) > 1 and not t.startswith(">&")]
        if name == "tee":
            targets += [t for t in argv if not t.startswith("-")]
        if name in _FETCHERS:
            targets += [argv[i + 1] for i, t in enumerate(argv[:-1]) if t in ("-o", "--output", "-O", "-OutFile", "-outfile")]
        for target in targets:
            path = _expand(target)
            if path and not path.isdigit() and path.lower() not in _NULL_SINKS:
                out.add(_normal(path, cwd))
    return out


def external_read(call, cfg=None) -> str | None:
    """
    The first file outside the workspace that a shell call prints, or None.
    With a profile, files the agent wrote itself and files in the policy's
    trusted folders are not counted.
    """
    root = call.workspace_root or call.cwd
    if not root:
        return None
    cwd = call.cwd or root
    written = _written_by(call, cwd)
    for command in call.commands:
        name = _name(command)
        if name in _CD:
            target = _expand(command.subcommand_path[0]) if command.subcommand_path else None
            if target:
                cwd = os.path.join(cwd, target)
            continue
        if name not in _READERS or (name in _GREPS and command.flags & _GREP_NO_TEXT):
            continue
        for operand in _read_operands(command, name):
            path = _expand(operand)
            if not path or _normal(path, call.cwd or root) in written:
                continue    # this same command wrote it (a log, a saved page): already judged
            if is_dependency(path if os.path.isabs(path) else os.path.join(cwd, path)):
                return path
            if _outside(path, root, cwd) and not (cfg is not None and _local_file(path, call, cfg, cwd=cwd)):
                return path
    return None
