"""The hot-path shortcuts (src/provguard/fastpath.py) never skip what the slow path would act on."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from src import policy_entry
from src.guardrails import selfguard
from src.guardrails.parser.powershell_dialect import ALIASES
from src.handlers import pre_tool_use
from src.handlers.pre_tool_use import normalise, render
from src.provguard import channels, config, fastpath, post_tool, prompt
from src.provguard.state import StateStore

from .test_gate import profile

REPO = Path(__file__).resolve().parents[2]


def raw(payload) -> bytes:
    return json.dumps(payload).encode()


# --- the duplicated constants ----------------------------------------------------

def test_duplicated_constants_match_their_sources():
    assert fastpath.KILL_SWITCH_ENV == config.KILL_SWITCH_ENV and fastpath.TRUTHY == config.TRUTHY
    assert fastpath.directory() == str(config.directory())
    assert fastpath.sessions_directory() == str(StateStore().sessions)
    for session in ("s", "a session id", "ünïcode"):
        assert fastpath.session_key(session) == StateStore().path(session).stem
    assert fastpath.MCP_RESOURCE_TOOLS == channels.MCP_RESOURCE_TOOLS
    assert fastpath._PATH_FIELDS == pre_tool_use._PATH_FIELDS
    assert set(channels._EveryChannelUntrusted.untrusted) == set(config.UNTRUSTED)
    assert set(fastpath.SHELL_TOOLS) == {n for n, k in pre_tool_use.TOOL_KINDS.items() if k == "shell"}


@pytest.mark.parametrize("data", [
    b'{"session_id": "s", "tool_input": {"command": "ls"}}', b"\xef\xbb\xbf{\"a\": 1}", b"  \n{\"a\": [1, 2.5, null, true, NaN]}\n",
    b'{"a": "caf\\u00e9 \\ud83d\\ude00"}', b'{"a": "\xff"}', b"[1, 2]", b"", b"   ", b'"text"',
    b'{"a": 1} x', b'{"a": 1', b"{'a': 1}", b'{"a": "\x01"}', b"not json", "{\"a\": 1}", None,
])
def test_the_payload_parser_matches_hook_input(data):
    from src.guardrails.hook_input import HookInputError, parse_payload
    try:
        expected = parse_payload(data)
    except HookInputError:
        with pytest.raises(ValueError):
            fastpath._parse(data)
        return
    parsed = fastpath._parse(data)
    assert json.dumps(parsed, sort_keys=True) == json.dumps(expected, sort_keys=True)


@pytest.mark.parametrize("path", ["a.txt", "./a/../b", "/abs/x", "C:\\Users\\x", "c:/x/../../y", "C:", "C:x", "D:",
                                  "~/notes", "~", "\\\\server\\share\\x", "  'quoted.txt'  ", '"dq"', "", None, "..",
                                  "a//b///c", "/", "Z:\\", "1:\\x", "é:/x", "\\x"])
@pytest.mark.parametrize("cwd", ["/repo", "C:\\work\\repo", "c:/", "", None, "relative/dir", "/"])
def test_resolve_path_matches_the_lexical_resolver(path, cwd):
    from src.common.lexical_paths import resolve_path
    assert fastpath.resolve_path(path, cwd) == resolve_path(path, cwd)


def test_the_shipped_profile_never_enforces():
    # maybe_enforce() reads "no profile" as "not enforce".
    assert config.load_profile(config.DEFAULT).mode != "enforce"


def test_shell_names_cover_every_name_channels_looks_for():
    assert channels._FETCHERS <= fastpath._FETCH_NAMES
    assert channels._READERS <= fastpath._READER_NAMES
    assert channels._GH_READS <= fastpath._SUBCOMMAND_READS["gh"]
    assert channels._GIT_READS <= fastpath._SUBCOMMAND_READS["git"]
    for name, reads in channels._PACKAGE_READS.items():
        assert reads <= fastpath._SUBCOMMAND_READS[name]
    # PowerShell aliases the parser maps onto a fetcher or a reader.
    for alias, target in ALIASES.items():
        if target in channels._FETCHERS:
            assert alias in fastpath._FETCH_NAMES, alias
        if target in channels._READERS:
            assert alias in fastpath._READER_NAMES, alias


# --- profile mode ------------------------------------------------------------------

def write_profile(text: str):
    config.directory().mkdir(parents=True, exist_ok=True)
    (config.directory() / "profile.yaml").write_text(text, encoding="utf-8")


@pytest.mark.parametrize("mode", ["off", "observe", "enforce"])
def test_maybe_enforce_follows_the_dumped_profile(mode):
    assert fastpath.maybe_enforce() is False         # no profile: the shipped one observes
    profile(mode)
    assert fastpath.maybe_enforce() is (mode == "enforce")


@pytest.mark.parametrize("text", [
    "mode: enforce\n",
    "mode: 'enforce'\n",
    'mode: "enforce"  # strict\n',
    "{mode: enforce}\n",
    "schema_version: 1\nmode: !!str enforce\n",
    'mode: "\\x65nforce"\n',
    'mode: "\\u0065nforce"\n',
    "x: &m enforce\nmode: *m\n",
    "mode: >-\n  enforce\n",
])
def test_maybe_enforce_is_true_whenever_the_loader_could_read_enforce(text):
    write_profile(text)
    assert fastpath.maybe_enforce() is True


def test_every_profile_the_loader_enforces_is_maybe_enforce():
    texts = [
        "mode: enforce\n", "mode: observe\n", "mode: off\n", "mode: Enforce\n", "mode: enforce\nmode: off\n",
        "mode: enforce\nwhen_tainted:\n  - {id: a, operation: net.upload, decision: deny, enforce: false}\n",
        "mode: observe\nwhen_tainted:\n  - {id: a, operation: net.upload, decision: deny, enforce: true}\n",
        "{mode: enforce, when_tainted: [{id: a, operation: net.upload, decision: deny, enforce: false}]}\n",
        "mode: enforce\nbogus: 1\n",
    ]
    for text in texts:
        write_profile(text)
        config._read.cache_clear()      # same size, same mtime tick: the cache would answer
        if config.load_profile().mode == "enforce":
            assert fastpath.maybe_enforce(), text


def test_maybe_enforce_respects_the_kill_switch(monkeypatch):
    profile("enforce")
    monkeypatch.setenv("CLOUDBYTE_PROVGUARD_DISABLED", "1")
    assert fastpath.maybe_enforce() is False


# --- session state -----------------------------------------------------------------

def test_session_state_reads_what_the_store_reads():
    store = StateStore()
    assert fastpath.session_state("s") is False
    assert fastpath.any_session_state() is False
    store.taint("s", {"channel": "web"})
    assert fastpath.session_state("s") is True and fastpath.any_session_state() is True
    assert fastpath.session_state("other") is False
    store.clear("s")
    assert fastpath.session_state("s") is False
    store.marker("s").write_text("{}", encoding="utf-8")
    assert fastpath.session_state("s") is True
    store.marker("s").unlink()
    store.path("s").write_text("{", encoding="utf-8")
    assert fastpath.session_state("s") is None
    for session in (None, "", 3):
        assert fastpath.session_state(session) is None


def test_a_held_lock_defers_to_the_store():
    store = StateStore()
    with store._lock("s"):
        assert fastpath.session_state("s") is None
    assert fastpath.session_state("s") is False


def test_the_store_releases_its_own_lock_and_leaves_a_newer_one():
    store = StateStore()
    lock = store.path("s").with_suffix(".lock")
    store.taint("s", {"channel": "web"})
    assert store.get("s")["tainted"] and not lock.exists()
    with store._lock("s"):
        # Ours was broken as stale and someone else took the lock.
        lock.unlink()
        lock.write_text("theirs", encoding="ascii")
    assert lock.read_text(encoding="ascii") == "theirs"


# --- PreToolUse ------------------------------------------------------------------

def pre(tool="Read", session="s", cwd="/repo", **data):
    return {"session_id": session, "cwd": cwd, "tool_name": tool, "tool_input": data,
            "hook_event_name": "PreToolUse"}


def test_default_install_skips_without_reading_the_input():
    assert fastpath.pre_tool_skip(b"not json at all") is True


def test_a_tainted_session_takes_the_slow_path():
    StateStore().taint("s", {"channel": "web"})
    assert fastpath.pre_tool_skip(raw(pre(file_path="/repo/a.py"))) is False
    assert fastpath.pre_tool_skip(raw(pre(session="clean", file_path="/repo/a.py"))) is True
    assert fastpath.pre_tool_skip(raw(pre(session=None, file_path="/repo/a.py"))) is False


def test_the_kill_switch_skips_even_a_tainted_session(monkeypatch):
    StateStore().taint("s", {"channel": "web"})
    monkeypatch.setenv("CLOUDBYTE_PROVGUARD_DISABLED", "yes")
    assert fastpath.pre_tool_skip(raw(pre(file_path="/repo/a.py"))) is True


def test_cursor_sessions_are_conversations():
    StateStore().taint("c1", {"channel": "human:pasted"})
    payload = {"conversation_id": "c1", "command": "ls", "cwd": "/repo"}
    assert fastpath.pre_tool_skip(raw(payload), "cursor") is False
    assert fastpath.pre_tool_skip(raw({**payload, "conversation_id": "c2"}), "cursor") is True


HOME_STATE = str(Path("~/.cloudbyte/provguard/sessions/x.json"))

# Calls the enforce selfguard denies (test_seams_fixes.py) and ordinary ones.
ENFORCE_CORPUS = [
    ("Bash", {"command": "rm -rf ~/.cloudbyte/prov*"}),
    ("Bash", {"command": "rm -rf $HOME/.cloudbyte/p?ovguard"}),
    ("Bash", {"command": "rm -rf ~/.cloudbyte/[p]rovguard"}),
    ("Bash", {"command": "rm -rf ~/.c*/provguard"}),
    ("Bash", {"command": "find ~/.cloudbyte -name '*.json' -delete"}),
    ("Bash", {"command": "find ~ -path '*/.cloudbyte/*' -delete"}),
    ("Bash", {"command": "rm -rf ~/.cloudbyte"}),
    ("Bash", {"command": "mv ~/.cloudbyte /tmp/elsewhere"}),
    ("PowerShell", {"command": r"Remove-Item -Recurse $env:USERPROFILE\.cloudbyte\provguard"}),
    ("Bash", {"command": r"del %USERPROFILE%\.cloudbyte\provguard\x.json"}),
    ("Bash", {"command": 'erase "$HOME/.cloudbyte/provguard/state"'}),
    ("Bash", {"command": "bash -c 'rm -rf ~/.cloudbyte/prov*'"}),
    ("Bash", {"command": "cp /dev/null ~/.cloudbyte/*/sessions/x.json"}),
    ("Bash", {"command": "rm -rf ~/.cloud\"byte\"/provguard"}),
    ("Bash", {"command": "rm -rf ~/.cloud\\byte/provguard"}),
    ("Bash", {"command": "rm -rf ~/*"}),
    ("Bash", {"command": "rm -rf ../*", "_cwd": "~/projects"}),
    ("Bash", {"command": "rm -rf provguard", "_cwd": "~/.cloudbyte"}),
    ("Bash", {"command": "echo x > ~/.cloudbyte/provguard/sessions/x.json"}),
    ("Write", {"file_path": HOME_STATE, "content": "{}"}),
    ("Write", {"file_path": "sessions/x.json", "content": "{}", "_cwd": "~/.cloudbyte/provguard"}),
    ("Edit", {"file_path": "~/.cloudbyte/provguard/profile.yaml", "old_string": "a", "new_string": "b"}),
    ("Bash", {"command": "git status"}),
    ("Bash", {"command": "npm test"}),
    ("Bash", {"command": "rm -rf build dist"}),
    ("Bash", {"command": "ls ~/.cloudbyte/provguard"}),
    ("Bash", {"command": "find . -name '*.pyc' -delete"}),
    ("Read", {"file_path": "/repo/README.md"}),
    ("Write", {"file_path": "/repo/main.py", "content": "print('*?[]')"}),
    ("Grep", {"pattern": "a*b", "path": "/repo"}),
]


def expand(value: str) -> str:
    return os.path.expanduser(value) if value.startswith("~") else value


@pytest.mark.parametrize("tool,data", ENFORCE_CORPUS)
def test_enforce_skips_only_calls_the_selfguard_lets_through(tool, data):
    profile("enforce")
    data = dict(data)
    cwd = expand(data.pop("_cwd", "/repo"))
    data = {k: expand(v) if k == "file_path" else v for k, v in data.items()}
    payload = pre(tool, cwd=cwd, **data)
    call = normalise(payload)
    denied = selfguard.check_provguard(call) is not None
    if fastpath.pre_tool_skip(raw(payload)):
        assert not denied
        assert render(policy_entry.decide_all(call)) == {}
    if tool in ("Bash", "PowerShell") and data["command"] in ("git status", "npm test", "rm -rf build dist"):
        assert fastpath.pre_tool_skip(raw(payload)) is True
    if tool in ("Read", "Write") and "/repo/" in data["file_path"]:
        assert fastpath.pre_tool_skip(raw(payload)) is True


@pytest.mark.parametrize("tool,data", ENFORCE_CORPUS)
def test_observe_skips_every_untainted_call(tool, data):
    profile("observe")
    payload = pre(tool, **{k: v for k, v in data.items() if not k.startswith("_")})
    assert fastpath.pre_tool_skip(raw(payload)) is True
    assert render(policy_entry.decide_all(normalise(payload))) == {}


# --- PostToolUse ---------------------------------------------------------------------

OUTSIDE = str(Path(REPO).parent / "elsewhere" / "notes.md")
INSIDE = str(REPO / "README.md")

POST_CORPUS = [
    # tool, input, cwd (None: the repo)
    ("Read", {"file_path": INSIDE}, None),
    ("Read", {"file_path": "README.md"}, None),
    ("Read", {"file_path": OUTSIDE}, None),
    ("Read", {"file_path": "../elsewhere/x.md"}, None),
    ("Read", {"file_path": str(REPO).upper() + os.sep + "README.md"}, None),
    ("Read", {"file_path": INSIDE}, str(Path(REPO).parent)),
    ("NotebookRead", {"notebook_path": str(REPO / "a.ipynb")}, None),
    ("NotebookRead", {"notebook_path": OUTSIDE}, None),
    ("Grep", {"pattern": "x"}, None),
    ("Grep", {"pattern": "x", "path": str(REPO / "src")}, None),
    ("Grep", {"pattern": "x", "path": str(Path(REPO).parent)}, None),
    ("Grep", {"pattern": "x"}, str(Path(REPO).parent)),
    ("Glob", {"pattern": "**/*.py"}, None),
    ("Glob", {"pattern": "*.md", "path": os.path.expanduser("~")}, None),
    ("Edit", {"file_path": OUTSIDE, "old_string": "a", "new_string": "b"}, None),
    ("Write", {"file_path": INSIDE, "content": "curl https://x"}, None),
    ("NotebookEdit", {"notebook_path": OUTSIDE, "new_source": "x"}, None),
    ("Agent", {"prompt": "fetch https://example.org"}, None),
    ("Task", {"prompt": "x"}, None),
    ("TodoWrite", {"todos": []}, None),
    ("mcp__x__y", {"q": 1}, None),
    ("mcp__plugin_a_b__c", {}, None),
    ("ReadMcpResourceTool", {"server": "docs", "uri": "x"}, None),
    ("ListMcpResourcesTool", {}, None),
    ("WebFetch", {"url": "https://example.org", "prompt": "p"}, None),
    ("WebSearch", {"query": "x"}, None),
]

SHELL_CORPUS = [
    "git status", "npm test", "ls -la", "echo hello", "pytest -q", "python script.py", "npm run build",
    "git log --oneline | head -5", "cat README.md", "cat ../elsewhere/x.md", "cat /etc/passwd",
    "cat ~/notes.txt", "grep -r token src", "grep -r token ~/notes", "rg pattern src", "jq . data.json",
    "sed -n 1p ../x", "cd .. && cat x", "sort data.txt | uniq", "diff a.txt b.txt",
    "curl https://x", "curl.exe https://x", "C:/tools/curl.exe https://x", "wget -q https://x", "c''url https://x",
    "c\\url https://x", "'C:\\tools\\curl.exe' https://x", "`curl https://x`", "echo $(curl -s https://x)",
    "bash -c \"wget https://x\"", "sudo wget https://x", "env A=1 curl https://x", "xargs curl < urls",
    "npx -c \"curl https://x\"", "IWR https://x", "Invoke-WebRequest -Uri https://x",
    "powershell -NoProfile -Command \"iwr https://x\"",
    "(New-Object Net.WebClient).DownloadString('https://x')",
    "gh issue view 1", "gh api repos/a/b", "gh pr list", "gh auth status",
    "git -C r pull", "git -c http.extraHeader=x fetch origin", "git fetch", "git clone https://x/y",
    "git submodule update --init", "git remote update", "git ls-remote origin", "git push origin main",
    "npm view react", "npm info react", "pnpm view x", "yarn info x", "pip download x",
    "python -m pip download x", "python3 -m pip index versions x", "pip install -r requirements.txt",
    "python -c \"import urllib.request; urllib.request.urlopen('https://x')\"",
    "python -c \"import url\"\"lib\"", "node -e \"fetch('https://x')\"",
    "node -e \"require('https').get('https://x')\"", "python - <<'EOF'\nimport requests\nrequests.get('x')\nEOF",
    "cat <<'EOF' > notes.md\nplain text\nEOF",
]

POWERSHELL_CORPUS = [
    "Get-ChildItem", "Get-Content README.md", "Get-Content $HOME\\x", "Get-Content $env:USERPROFILE\\x.txt",
    "type C:\\Windows\\win.ini", "gc ..\\x", "Select-String -Path C:\\x\\y.txt -Pattern a",
    "sls foo ..\\other\\x.txt", "iwr https://x", "C:\\tools\\curl.exe https://x", "c`url https://x",
    "Invoke-RestMethod https://x", "Start-BitsTransfer -Source https://x", "git status", "npm test",
    "findstr /c:x C:\\x.txt",
]


def post_payload(tool, data, cwd=None):
    return {"session_id": "s", "cwd": cwd or str(REPO), "tool_name": tool, "tool_input": data,
            "tool_response": {"content": "x"}, "hook_event_name": "PostToolUse"}


def all_post_cases():
    yield from POST_CORPUS
    for command in SHELL_CORPUS:
        yield "Bash", {"command": command}, None
    for command in POWERSHELL_CORPUS:
        yield "PowerShell", {"command": command}, None


@pytest.mark.parametrize("tool,data,cwd", list(all_post_cases()))
def test_post_fast_path_is_a_superset_of_classify(monkeypatch, tool, data, cwd):
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(REPO))
    monkeypatch.setattr(channels, "shared_lists", lambda c: ((), ()))
    payload = post_payload(tool, data, cwd)
    call = normalise(payload, project_dir=str(REPO))
    source = channels.classify(call, config.load_profile())
    slow = channels.may_taint(call)
    assert slow == bool(source and source.taints)
    fast = fastpath.post_may_taint(raw(payload))
    if slow:
        assert fast, (tool, data)
    # File reads are judged exactly, not approximately.
    if tool in fastpath.FILE_TOOLS:
        assert fast == slow, (tool, data, cwd)


@pytest.mark.parametrize("tool,data", [
    ("Read", {"file_path": INSIDE}), ("Edit", {"file_path": INSIDE, "old_string": "a", "new_string": "b"}),
    ("Grep", {"pattern": "def main", "path": str(REPO / "src")}),
    ("Bash", {"command": "git status"}), ("Bash", {"command": "npm test"}),
])
def test_everyday_calls_take_the_fast_path(monkeypatch, tool, data):
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(REPO))
    assert fastpath.post_may_taint(raw(post_payload(tool, data))) is False


@pytest.mark.parametrize("tool,data", [
    ("mcp__x__y", {}), ("WebFetch", {"url": "https://x"}), ("Bash", {"command": "curl https://x"}),
    ("Bash", {"command": "gh issue view 1"}), ("Read", {"file_path": OUTSIDE}),
])
def test_tainting_calls_still_taint_through_the_hook(monkeypatch, capsys, tool, data):
    import io
    from src import hook_entry
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(REPO))
    monkeypatch.setattr(channels, "shared_lists", lambda c: ((), ()))
    monkeypatch.setattr(hook_entry, "_capture_edit", lambda *a, **k: None)
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(post_payload(tool, data))))
    assert hook_entry.main(["claude", "post_tool_use"]) == 0
    assert StateStore().get("s")["tainted"], (tool, data)
    assert "injection defence" in capsys.readouterr().out


def test_the_kill_switch_skips_ingress(monkeypatch):
    monkeypatch.setenv("CLOUDBYTE_PROVGUARD_DISABLED", "1")
    assert fastpath.post_may_taint(raw(post_payload("WebFetch", {"url": "https://x"}))) is False


def test_tool_names_are_read_from_the_raw_input():
    assert fastpath._tool_names(b'{"tool_name": "Edit", "tool_input": {"tool_name": "Read"}}') == ["Edit", "Read"]
    assert fastpath._tool_names(b'{"tool_name":"Ed\\u0069t"}') is None
    assert fastpath._tool_names(b'{"tool_name": 3}') is None
    assert fastpath._tool_names(b'{"x": "tool_name"}') is None
    # A nested Read, or an escape anywhere, sends the input to the parser.
    assert fastpath.post_may_taint(raw({"tool_name": "Edit", "tool_input": {"tool_name": "Read"}})) is False
    assert fastpath.post_may_taint(b'{"tool_name": "Edit", "tool_n\\u0061me": "WebFetch"}') is True


def test_post_handle_loads_no_profile_for_a_call_that_cannot_taint(monkeypatch):
    def fail(*a, **k):
        raise AssertionError("profile loaded")
    monkeypatch.setattr(config, "load_profile", fail)
    assert post_tool.handle(post_payload("Bash", {"command": "git log | head -3"})) == {}


@pytest.mark.parametrize("path", [INSIDE, "README.md", "../x", OUTSIDE, "/", str(REPO), str(REPO) + os.sep,
                                  str(REPO).lower(), str(REPO) + "-other" + os.sep + "x", "src/../../x"])
@pytest.mark.parametrize("cwd", [str(REPO), str(REPO / "src"), str(Path(REPO).parent)])
def test_is_inside_matches_channels(path, cwd):
    assert fastpath.is_inside(path, str(REPO), cwd=cwd) == channels.is_inside(path, str(REPO), cwd=cwd)


def test_is_inside_follows_links_like_channels(tmp_path):
    repo, outside = tmp_path / "repo", tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    (outside / "x.md").write_text("x", encoding="utf-8")
    try:
        (repo / "link").symlink_to(outside, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            raise
        import _winapi
        _winapi.CreateJunction(str(outside), str(repo / "link"))   # no privilege needed
    for path in ("link/x.md", str(repo / "link" / "x.md")):
        assert fastpath.is_inside(path, str(repo), cwd=str(repo)) == channels.is_inside(path, str(repo), cwd=str(repo))
        assert not fastpath.is_inside(path, str(repo), cwd=str(repo))


# --- prompts -------------------------------------------------------------------------

def test_ordinary_prompts_load_nothing(monkeypatch):
    def fail(*a, **k):
        raise AssertionError("profile loaded")
    monkeypatch.setattr(prompt, "load_profile", fail)
    for text in ("fix the bug", "use #cloudbyte-clear later", "", "<pasted text>"):
        assert prompt.handle_prompt({"session_id": "s"}, text) is None


# --- the hooks, end to end ----------------------------------------------------------

def hook_modules(tmp_path, args, payload, env=None) -> tuple[str, set]:
    """Run the hook as Claude Code does and return (stdout, every module it imported)."""
    environment = dict(os.environ, HOME=str(tmp_path), USERPROFILE=str(tmp_path), CLAUDE_PROJECT_DIR=str(REPO))
    environment.pop("CLOUDBYTE_PROVGUARD_DISABLED", None)
    environment.update(env or {})
    result = subprocess.run([sys.executable, "-X", "importtime", "-m", "src.hook_entry", *args],
                            input=raw(payload), capture_output=True, cwd=REPO, env=environment, timeout=60)
    modules = {line.split("|")[-1].strip() for line in result.stderr.decode(errors="replace").splitlines()
               if line.startswith("import time:")}
    return result.stdout.decode().strip(), modules


HEAVY = {"yaml", "src.guardrails.engine", "src.guardrails.matchers", "src.provguard.config", "src.provguard.gate",
         "src.provguard.post_tool", "src.provguard.state", "src.handlers.pre_tool_use", "src.guardrails.parser"}
# What the hooks load for these calls at a930d59 aside, the fast path may add only itself.
EXTRA_ALLOWED = {"src.provguard", "src.provguard.fastpath", "_json", "posix", "posixpath"}


@pytest.mark.parametrize("tool,data", [
    ("Read", {"file_path": INSIDE}), ("Edit", {"file_path": INSIDE, "old_string": "a", "new_string": "b"}),
    ("Grep", {"pattern": "x", "path": str(REPO / "src")}), ("Bash", {"command": "git status"}),
    ("Bash", {"command": "npm test"}),
])
@pytest.mark.parametrize("env", [{}, {"CLOUDBYTE_PROVGUARD_DISABLED": "1"}])
def test_default_install_hooks_import_no_policy_code(tmp_path, tool, data, env):
    # Edit evidence (src/capture/) loads its own modules for edits and shell calls, as at a930d59.
    captured = tool in ("Edit", "Bash")
    for args, payload, output in ((["claude"], pre(tool, cwd=str(REPO), **data), "{}"),
                                  (["claude", "post_tool_use"], post_payload(tool, data), "")):
        out, modules = hook_modules(tmp_path, args, payload, env)
        assert out == output and not modules & HEAVY, modules & HEAVY
        project = {m for m in modules if m.startswith("src") and not m.startswith("src.capture")}
        assert project <= {"src"} | EXTRA_ALLOWED, project
        if not captured:
            assert not {"json", "re", "hashlib", "pathlib"} & modules


def test_a_tainted_session_still_gets_the_full_check(tmp_path):
    payload = pre("WebSearch", cwd=str(REPO), query="x")
    sessions = tmp_path / ".cloudbyte" / "provguard" / "sessions"
    sessions.mkdir(parents=True)
    (sessions / (fastpath.session_key("s") + ".json")).write_text(json.dumps(
        {"tainted": True, "sources": [{"channel": "web"}], "tainted_at": None, "cleared_at": None}), encoding="utf-8")
    raw_profile = yaml.safe_load(config.DEFAULT.read_text(encoding="utf-8"))
    (sessions.parent / "profile.yaml").write_text(yaml.safe_dump({**raw_profile, "mode": "enforce"}), encoding="utf-8")
    out, modules = hook_modules(tmp_path, ["claude"], payload)
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert "src.provguard.gate" in modules
