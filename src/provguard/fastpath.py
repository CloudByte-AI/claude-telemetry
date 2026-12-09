"""
Cheap answers for the hook hot path, before any provguard code is imported.

The shipped profile observes, so provguard counts as active on every install
and the hooks can no longer skip the guardrails engine the way they could when
Guardrails was the only module. Almost every call has nothing for provguard to
do, though: the session is untainted (so the gate has no opinion) and the tool
cannot bring untrusted content in (so there is nothing to track). This module
proves that with `os` alone (plus `json` and `re` when the input must be read),
and src/hook_entry.py prints "no opinion" without loading the rest.

Every check here is a SUPERSET of the real one: when it cannot prove that the
slow path would do nothing, it says so and the slow path decides. Nothing is
imported on the way to "no opinion" beyond what the interpreter already has:
the input is parsed by the C JSON scanner and session ids hashed by the
built-in sha256, because on Windows every module file a hook loads costs about
a millisecond of process start. The real checks are:

    pre_tool_skip    gate.decide (session taint) and, in enforce,
                     selfguard.check_provguard (the agent changing its own state)
    post_may_taint   channels.classify (what can taint a session)

tests/provguard/test_fastpath.py holds the equivalence tests; the constants
duplicated from config.py and state.py are asserted equal there.
"""

import os

# Duplicated from config.py (KILL_SWITCH_ENV, TRUTHY, directory()) and state.py
# (the sessions folder and its file names): importing either loads yaml or
# tempfile. Asserted equal in test_fastpath.py.
KILL_SWITCH_ENV = "CLOUDBYTE_PROVGUARD_DISABLED"
TRUTHY = ("1", "true", "yes", "on")
_RELATIVE_DIR = (".cloudbyte", "provguard")
_PROFILE = "profile.yaml"
_SESSIONS = "sessions"
_MAX_PROFILE_BYTES = 1_000_000      # config._read rejects a larger profile and observes


def disabled() -> bool:
    """The kill switch: provguard is off whatever the profile says."""
    return os.environ.get(KILL_SWITCH_ENV, "").strip().lower() in TRUTHY


def directory() -> str:
    return os.path.join(os.path.expanduser("~"), *_RELATIVE_DIR)


def sessions_directory() -> str:
    return os.path.join(directory(), _SESSIONS)


def session_key(session_id: str) -> str:
    """The file stem state.StateStore.path() uses for a session (hashlib's sha256)."""
    try:
        from _sha2 import sha256
    except ImportError:
        from hashlib import sha256
    return sha256(session_id.encode()).hexdigest()


# -- session taint ------------------------------------------------------------

def any_session_state() -> bool:
    """
    Whether any session has a state file or taint marker. False only when the
    sessions folder is missing or holds neither, so no session can be tainted;
    True when it cannot be listed.
    """
    try:
        with os.scandir(sessions_directory()) as entries:
            return any(entry.name.endswith((".json", ".tainted")) for entry in entries)
    except FileNotFoundError:
        return False
    except OSError:
        return True


def session_state(session_id) -> bool | None:
    """
    False when this session is certainly untainted, True when it is certainly
    tainted, None when the state store has to decide (no usable session id, a
    write in progress, an unreadable or corrupt file). Reads what
    StateStore.get() reads, without its lock: a write replaces the file
    atomically, and a held lock sends the caller to the store, which waits.
    """
    if not isinstance(session_id, str) or not session_id:
        return None
    try:
        stem = os.path.join(sessions_directory(), session_key(session_id))
        if os.path.exists(stem + ".tainted"):
            return True
        if os.path.exists(stem + ".lock"):
            return None
        try:
            with open(stem + ".json", encoding="utf-8") as stream:
                text = stream.read()
        except FileNotFoundError:
            return False
        data = _decode(text)
    except Exception:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
        return None
    tainted = data.get("tainted")
    if tainted is False:
        return False
    return True if tainted is True else None


# -- profile mode -------------------------------------------------------------

_ESCAPES = ("\\x", "\\u", "\\U", "\\\n", "\\\r")


def maybe_enforce() -> bool:
    """
    False only when the injection defence profile cannot be in enforce, read
    without YAML: no profile (the shipped one observes; asserted in
    test_fastpath.py), the kill switch, or a profile whose text cannot spell
    `enforce` as a value. True when in doubt.
    """
    if disabled():
        return False
    path = os.path.join(directory(), _PROFILE)
    try:
        size = os.stat(path).st_size
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if size > _MAX_PROFILE_BYTES:
        return False
    try:
        with open(path, "rb") as stream:
            text = stream.read(_MAX_PROFILE_BYTES + 1).decode("utf-8-sig")
    except UnicodeDecodeError:
        return False        # config.load_profile cannot read it either, and observes
    except OSError:
        return True
    if any(escape in text for escape in _ESCAPES):
        return True         # a double-quoted escape could spell it (`"\x65nforce"`)
    if "enforce" not in text.lower():
        return False
    import re
    # `enforce:` is a rule's key (`{..., enforce: false}`), never the mode's value:
    # a value followed by `: ` would be a mapping, which the loader rejects.
    keys = re.compile(r"""(?:"enforce"|'enforce')[ \t]*:|\benforce[ \t]*:(?=[ \t\r\n]|$)""", re.I | re.M)
    return "enforce" in keys.sub("", text).lower()


# -- PreToolUse ---------------------------------------------------------------

class _Decoding:
    """json.loads()'s defaults, as the C scanner reads them from its context."""
    strict = True
    object_hook = None
    object_pairs_hook = None
    parse_float = float
    parse_int = int
    parse_constant = staticmethod({"NaN": float("nan"), "Infinity": float("inf"),
                                   "-Infinity": float("-inf")}.__getitem__)


def _decode(text: str):
    """json.loads(text) without importing json (its package pulls in `re`). Raises ValueError."""
    try:
        from _json import make_scanner
    except ImportError:
        import json
        return json.loads(text)
    try:
        value, end = make_scanner(_Decoding)(text, 0)
    except StopIteration:
        raise ValueError("not JSON") from None
    if end != len(text):
        raise ValueError("extra data after the JSON value")
    return value


def _parse(raw) -> dict:
    """src.guardrails.hook_input.parse_payload, imports aside (asserted equal in test_fastpath.py)."""
    if isinstance(raw, (bytes, bytearray)):
        text = bytes(raw).decode("utf-8-sig", errors="replace")
    else:
        text = raw or ""
    text = text.lstrip("\ufeff").strip()
    if not text:
        return {}
    payload = _decode(text)
    return payload if isinstance(payload, dict) else {}


def _strings(value, key=None, depth=0):
    """(key, text) for every string in a payload, nested ones included."""
    if depth > 20:
        return
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, dict):
        for k, item in value.items():
            yield from _strings(item, k, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item, key, depth + 1)


# Characters a shell drops from a word (quotes, escapes, line continuations), so
# `.cloud"byte"` and `.cloud\byte` both read as `.cloudbyte` once they are gone.
_DROPPED = str.maketrans("", "", "'\"\\`^\r\n")
_GLOB = frozenset("*?[]")


def could_touch_state(payload: dict) -> bool:
    """
    Whether selfguard.check_provguard could deny this call. Its every deny needs
    `.cloudbyte` in a path (the operand, or the cwd a relative one resolves
    from, both payload strings) or, for a shell command, a glob that could
    expand to it. So: any payload string naming `.cloud...` once a shell's
    quoting is dropped, or a glob character in a command.
    """
    for key, text in _strings(payload):
        if ".cloud" in text.lower().translate(_DROPPED):
            return True
        if key == "command" and not _GLOB.isdisjoint(text):
            return True
        if key == "tool_input" and text.lstrip().startswith("{"):
            # Cursor sends some tool_input as a JSON string.
            try:
                if could_touch_state(_decode(text)):
                    return True
            except Exception:
                return True
    return False


def pre_tool_skip(raw, platform: str = "claude") -> bool:
    """
    True when provguard certainly has no opinion on this PreToolUse and nothing
    to record: off, or an untainted session in observe, or an untainted session
    in enforce whose call cannot reach the injection defence's own state.
    Never raises; False when in doubt.
    """
    try:
        if disabled():
            return True
        enforce = maybe_enforce()
        stored = any_session_state()
        if not stored and not enforce:
            return True
        payload = _parse(raw)
        session = payload.get("conversation_id" if platform == "cursor" else "session_id")
        if not isinstance(session, str) or not session:
            return False
        if stored and session_state(session) is not False:
            return False
        return not (enforce and could_touch_state(payload))
    except Exception:
        return False


# -- PostToolUse --------------------------------------------------------------

# Tools channels.classify can mark untrusted; any other tool never taints.
# MCP tools (`mcp__*`) are matched by prefix.
MCP_RESOURCE_TOOLS = ("ReadMcpResourceTool", "ListMcpResourcesTool")
WEB_TOOLS = ("WebFetch", "WebSearch")
FILE_TOOLS = ("Read", "Grep", "Glob", "NotebookRead")
SHELL_TOOLS = ("Bash", "PowerShell")
_MAYBE_TAINTING = frozenset(MCP_RESOURCE_TOOLS + WEB_TOOLS + FILE_TOOLS + SHELL_TOOLS)
_PATH_FIELDS = ("file_path", "notebook_path", "path")     # pre_tool_use._PATH_FIELDS

_TOOL_NAME_KEY = b'"tool_name"'


def _tool_names(raw: bytes):
    """
    Every value of a `"tool_name"` key in the raw input, or None when one is not
    a plain string (escaped, or not a string) or there is none: then the JSON
    must be read. Inside a JSON string a quote is escaped, so an unescaped
    `"tool_name"` is a key or a value of exactly that text.
    """
    names = []
    start = raw.find(_TOOL_NAME_KEY)
    while start >= 0:
        rest = raw[start + len(_TOOL_NAME_KEY):].lstrip()
        if rest[:1] == b":":
            value = rest[1:].lstrip()
            if value[:1] != b'"':
                return None
            end = value.find(b'"', 1)
            if end < 0 or b"\\" in value[1:end]:
                return None
            names.append(value[1:end].decode("utf-8", errors="replace"))
        start = raw.find(_TOOL_NAME_KEY, start + 1)
    return names or None


def _maybe_tainting_tool(name: str) -> bool:
    return name.startswith("mcp__") or name in _MAYBE_TAINTING


def post_may_taint(raw) -> bool:
    """
    Whether provguard's PostToolUse step could taint the session for this call
    (channels.classify). False only when it certainly could not. Never raises.
    """
    try:
        if disabled():
            return False
        if isinstance(raw, (bytes, bytearray)) and b"\\u" not in raw:
            # With a unicode escape anywhere, the key itself could be spelled with one.
            names = _tool_names(bytes(raw))
            if names is not None and not any(_maybe_tainting_tool(n) for n in names):
                return False
        return payload_may_taint(_parse(raw))
    except Exception:
        return True


def payload_may_taint(payload: dict, project_dir: str | None = None) -> bool:
    """post_may_taint for a parsed Claude Code payload. Raises on input it cannot judge."""
    name = str(payload.get("tool_name") or "")
    if name.startswith("mcp__") or name in MCP_RESOURCE_TOOLS or name in WEB_TOOLS:
        return True
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    cwd = payload.get("cwd")
    if project_dir is None:
        project_dir = os.environ.get("CLAUDE_PROJECT_DIR") or None
    if name in FILE_TOOLS:
        return _file_read_external(tool_input, cwd, project_dir)
    if name in SHELL_TOOLS:
        return shell_may_taint(str(tool_input.get("command") or ""))
    return False


# Cursor's tool names (src/cursor/handlers/guardrails.py TOOL_KINDS): its shell
# tool is `Shell`, its MCP tools `MCP:<tool>`, and its paths may also sit in
# `target_file` and at the top level of the payload.
CURSOR_SHELL_TOOLS = ("Shell",)
_CURSOR_PATH_FIELDS = ("file_path", "notebook_path", "path", "target_file")


def _cursor_path(path):
    """guardrails._normalise_cwd: Cursor reports Windows paths as `/c:/...`."""
    if not path:
        return None
    text = str(path)
    return text[1:] if len(text) > 2 and text[0] == "/" and text[2] == ":" else text


def cursor_payload_may_taint(payload) -> bool:
    """
    post_may_taint for a parsed Cursor postToolUse / postToolUseFailure
    payload: whether channels.classify could taint for the call that
    post_tool.handle_cursor() builds from it. False only when it certainly
    could not. Never raises.
    """
    try:
        if disabled():
            return False
        if not isinstance(payload, dict):
            return True
        name = str(payload.get("tool_name") or "")
        if name.startswith(("MCP:", "mcp__")) or name in MCP_RESOURCE_TOOLS or name in WEB_TOOLS:
            return True
        tool_input = payload.get("tool_input")
        if isinstance(tool_input, str):
            tool_input = _decode(tool_input) if tool_input.strip() else {}
        if not isinstance(tool_input, dict):
            tool_input = {}
        if name in CURSOR_SHELL_TOOLS:
            return shell_may_taint(str(payload.get("command") or tool_input.get("command") or ""))
        if name in FILE_TOOLS:
            paths = {f: payload.get(f) or tool_input.get(f) for f in _CURSOR_PATH_FIELDS}
            roots = [_cursor_path(r) for r in (payload.get("workspace_roots") or []) if r]
            cwd = _cursor_path(payload.get("cwd") or tool_input.get("working_directory")) or (roots[0] if roots else None)
            if len(roots) > 1:
                from src.common.workspace_profiles import workspace_root_for
                root = workspace_root_for(cwd, roots)
            else:
                # workspace_root_for's answer for one root (or none), without its import.
                root = roots[0] if roots else None
            return _file_read_external(paths, cwd, root, fields=_CURSOR_PATH_FIELDS)
        return False
    except Exception:
        return True


def resolve_path(path, cwd):
    """
    src.common.lexical_paths.resolve_path without `re` (asserted equal in
    test_fastpath.py): what ToolCall.build() makes of a tool's path.
    """
    import posixpath
    if not path:
        return None
    text = str(path).strip().strip('"').strip("'")
    if not text:
        return None
    text = os.path.expanduser(text) if text.startswith("~") else text
    text = text.replace("\\", "/")
    drive, rest = _split_drive(text)
    if not drive and not rest.startswith("/") and cwd:
        base = str(cwd).replace("\\", "/").rstrip("/") or "/"
        drive, rest = _split_drive(posixpath.join(base, rest))
    return drive + posixpath.normpath(rest)


_ASCII_LETTERS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


def _split_drive(text: str) -> tuple:
    """lexical_paths.split_drive: (`C:`, `/rest`) for a drive path, (``, text) otherwise."""
    if len(text) >= 2 and text[0] in _ASCII_LETTERS and text[1] == ":" and (len(text) == 2 or text[2] in "\\/"):
        rest = text[2:]
        return text[:2], rest if rest.startswith("/") else "/" + rest
    return "", text


def _file_read_external(tool_input: dict, cwd, project_dir, fields=_PATH_FIELDS) -> bool:
    """channels.classify's Read / Grep / Glob branch, on the payload itself."""
    resolved = []
    for field in fields:
        if tool_input.get(field):
            path = resolve_path(str(tool_input[field]), cwd)
            if path and path not in resolved:
                resolved.append(path)
    root = project_dir or cwd or ""
    paths = resolved or [cwd or ""]
    return any(not is_inside(p, root, cwd=cwd) for p in paths)


def is_inside(path: str, root: str, cwd: str | None = None) -> bool:
    """
    channels.is_inside with os.path in place of pathlib (the same realpath, so
    symlinks and junctions resolve the same way). Inside only when both the
    platform's case folding and str.lower() (pathlib's) agree; asserted against
    channels.is_inside in test_fastpath.py.
    """
    if not path or not root:
        return False
    base = os.path.realpath(root)
    candidate = os.path.realpath(os.path.join(os.path.realpath(cwd or root), path))
    for fold in (os.path.normcase, str.lower if os.name == "nt" else str):
        b, c = fold(base), fold(candidate)
        if not (c == b or c.startswith(b if b.endswith(os.sep) else b + os.sep)):
            return False
    return True


# -- shell commands -----------------------------------------------------------
#
# channels.network_read / external_read look at the parsed command chain. Here
# the same names are looked for among the WORDS of the text, read as both
# shells would read them: quotes dropped, and backslashes either dropped (POSIX
# escapes) or path separators (PowerShell, where `C:\tools\curl.exe` names
# curl). A command that mixes literal backslashes with quoting goes to the
# parser. Asserted a superset of the parser's answer in test_fastpath.py.

_FETCH_NAMES = frozenset({
    "curl", "wget", "xh", "xhs", "http", "https", "httpie", "aria2c", "iwr", "irm",
    "invoke-webrequest", "invoke-restmethod", "start-bitstransfer",
})
_READER_NAMES = frozenset({
    "cat", "type", "get-content", "gc", "head", "tail", "less", "more", "sed", "awk", "gawk",
    "grep", "egrep", "fgrep", "rg", "select-string", "sls", "findstr", "bat", "nl", "strings",
    "xxd", "od", "cut", "sort", "uniq", "diff", "jq",
})
_SUBCOMMAND_READS = {
    "gh": frozenset({"api", "issue", "pr", "repo", "gist", "release", "run", "search", "browse", "workflow"}),
    "git": frozenset({"clone", "pull", "fetch", "ls-remote", "submodule", "remote"}),
    "npm": frozenset({"view", "info", "show", "v"}),
    "pnpm": frozenset({"view", "info"}),
    "yarn": frozenset({"info", "view"}),
    "pip": frozenset({"download", "index"}),
    "pip3": frozenset({"download", "index"}),
}
# Inline interpreter code and PowerShell .NET calls that reach the network
# (channels._NETWORK_CODE / _POWERSHELL_NETWORK), as lowercase fragments.
_NETWORK_FRAGMENTS = ("urllib", "requests", "http", "urlopen", "axios", "fetch", "webclient", "download")
_QUOTES = str.maketrans("", "", "'\"")
# Every ASCII character that cannot be part of a command name becomes a space;
# str.split() then also splits on Unicode whitespace, as the parser does.
_NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_+-")
_SEPARATORS = str.maketrans({chr(c): " " for c in range(128) if chr(c) not in _NAME_CHARS})


def _words(text: str) -> set:
    return set(text.translate(_SEPARATORS).split())


def shell_may_taint(command: str) -> bool:
    """Whether channels could find a network read or an outside-file read in this command."""
    if not command:
        return False
    if "\\" in command and any(mark in command for mark in "'\"`"):
        return True
    lowered = command.lower()
    unquoted = lowered.translate(_QUOTES)
    escaped = unquoted.replace("\\\r\n", "").replace("\\\n", "").replace("`\r\n", "").replace("`\n", "")
    readings = (escaped.replace("\\", "").replace("`", ""), unquoted.replace("\\", "/").replace("`", " "))
    if any(fragment in text for text in (lowered, *readings) for fragment in _NETWORK_FRAGMENTS):
        return True
    words = set().union(*(_words(text) for text in readings))
    if not words.isdisjoint(_FETCH_NAMES) or not words.isdisjoint(_READER_NAMES):
        return True
    return any(name in words and not words.isdisjoint(reads) for name, reads in _SUBCOMMAND_READS.items())


# -- state retention ----------------------------------------------------------

def sweep_due() -> bool:
    """Whether StateStore.maintain() has a daily sweep to run: there is state, and no sweep today."""
    import time
    root = directory()
    if not os.path.isdir(os.path.join(root, _SESSIONS)):
        return False
    try:
        return time.time() - os.stat(os.path.join(root, ".last-sweep")).st_mtime >= 86400
    except OSError:
        return True
