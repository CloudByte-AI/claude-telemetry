import json

import pytest

from src.guardrails import spool
from src.handlers.pre_tool_use import normalise
from src.provguard import channels, post_tool
from src.provguard.config import load_profile
from src.provguard.state import StateStore


@pytest.mark.parametrize("tool,data,taints", [
    ("mcp__tickets__lookup", {}, True), ("WebFetch", {"url": "https://example.org"}, True),
    ("WebSearch", {"query": "help"}, True), ("Read", {"file_path": "../outside.md"}, True),
    ("Grep", {"path": "/outside"}, True), ("Glob", {"path": "/outside"}, True),
    ("Read", {"file_path": "src/a.py"}, False), ("Read", {"file_path": "/repo/../outside"}, True),
    ("Read", {"file_path": "/repository/a"}, True), ("Grep", {}, False),
    ("Agent", {}, False), ("Task", {}, False), ("Write", {"file_path": "/outside"}, False),
    ("Bash", {"command": "curl https://example.org"}, True), ("Bash", {"command": "git status"}, False),
])
def test_channel_table(tool, data, taints):
    call = normalise({"tool_name": tool, "tool_input": data, "cwd": "/repo", "session_id": "s"})
    source = channels.classify(call, load_profile())
    assert bool(source and source.taints) is taints


def test_mcp_allowlist_is_exact(monkeypatch):
    monkeypatch.setattr(channels, "shared_lists", lambda c: (("tickets",), ()))
    call = normalise({"tool_name": "mcp__tickets__lookup", "tool_input": {}, "session_id": "s"})
    assert not channels.classify(call, load_profile()).taints


@pytest.mark.parametrize("entry,tool,taints", [
    # A server, however it is written, trusts every tool on it.
    ("tickets", "mcp__tickets__lookup", False),
    ("mcp__tickets", "mcp__tickets__lookup", False),
    ("mcp__tickets__", "mcp__tickets__lookup", False),
    (" tickets ", "mcp__tickets__lookup", False),
    # A tool name trusts that tool only.
    ("mcp__tickets__lookup", "mcp__tickets__lookup", False),
    ("mcp__tickets__lookup", "mcp__tickets__update", True),
    # Another server, or a name that only starts the same, stays untrusted.
    ("tickets", "mcp__tickets_admin__lookup", True),
    ("mcp__tickets__lookup", "mcp__other__lookup", True),
    ("ticket", "mcp__tickets__lookup", True),
    ("", "mcp__tickets__lookup", True),
    # Dashes and underscores in a server name compare alike, as for the plugin's own server.
    ("my-tickets", "mcp__my_tickets__lookup", False),
])
def test_mcp_allowlist_takes_server_or_tool_names(monkeypatch, entry, tool, taints):
    monkeypatch.setattr(channels, "shared_lists", lambda c: ((entry,), ()))
    call = normalise({"tool_name": tool, "tool_input": {}, "session_id": "s"})
    assert channels.classify(call, load_profile()).taints is taints


@pytest.mark.parametrize("entry,taints", [("tickets", False), ("mcp__tickets", False), ("mcp__tickets__lookup", True)])
def test_mcp_resource_reads_need_a_server_entry(monkeypatch, entry, taints):
    # Reading a server's resources is not one of its tools, so a tool entry does not cover it.
    monkeypatch.setattr(channels, "shared_lists", lambda c: ((entry,), ()))
    call = normalise({"tool_name": "ReadMcpResourceTool", "tool_input": {"server": "tickets", "uri": "x"},
                      "session_id": "s"})
    assert channels.classify(call, load_profile()).taints is taints


def test_both_post_events_taint_and_record_only_the_first_transition():
    payload = {"tool_name": "mcp__tickets__lookup", "tool_input": {}, "session_id": "s", "cwd": "/repo", "tool_response": "hello"}
    post_tool.handle(payload)
    post_tool.handle({**payload, "hook_event_name": "PostToolUseFailure", "error": "failed"}, failed=True)
    assert StateStore().get("s")["tainted"]
    rows = [r for _, r in spool.read_batch()]
    assert len(rows) == 1 and rows[0]["operation"] == "session.taint"
    assert rows[0]["module"] == "provguard" and rows[0]["action"] == "allow"


def test_real_hook_taints_without_pending_approvals(monkeypatch, capsys):
    import io
    from src import hook_entry
    payload = {"tool_name": "WebSearch", "tool_input": {"query": "x"}, "session_id": "s", "tool_response": "hello"}
    monkeypatch.setattr(hook_entry, "_capture_edit", lambda *a, **k: None)
    monkeypatch.setattr(hook_entry, "_has_shown_asks", lambda: False)
    monkeypatch.setattr(hook_entry, "_has_pending_approvals", lambda: False)
    monkeypatch.setattr(hook_entry.sys, "stdin", io.StringIO(json.dumps(payload)))
    assert hook_entry.main(["claude", "post_tool_use"]) == 0
    assert StateStore().get("s")["tainted"]


def test_original_workspace_survives_a_cwd_change(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(repo))
    post_tool.handle({"session_id": "s", "cwd": str(outside), "tool_name": "Read",
                      "tool_input": {"file_path": "vendor.md"}, "tool_response": "data"})
    assert StateStore().get("s")["sources"][0]["channel"] == "file:external"


def test_relative_paths_resolve_from_cwd_not_workspace(tmp_path):
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    assert not channels.is_inside("vendor.md", str(repo), cwd=str(outside))


def test_trust_list_failure_cannot_skip_taint(monkeypatch):
    def fail(call):
        raise OSError("unreadable trust lists")
    monkeypatch.setattr(channels, "shared_lists", fail)
    post_tool.handle({"session_id": "s", "tool_name": "mcp__tickets__lookup", "tool_input": {}, "tool_response": "data"})
    assert StateStore().get("s")["tainted"]


def test_detector_failure_cannot_skip_taint(monkeypatch):
    from src.provguard import detector
    def fail(text):
        raise RuntimeError("detector unavailable")
    monkeypatch.setattr(detector, "scan", fail)
    post_tool.handle({"session_id": "s", "tool_name": "WebFetch", "tool_input": {"url": "https://example.org"}, "tool_response": "data"})
    assert StateStore().get("s")["tainted"]


def test_failed_tools_are_registered_once_in_the_separate_hook_file():
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    configs = [json.loads((root / "hooks/hooks.json").read_text(encoding="utf-8"))]
    manifest = json.loads((root / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))
    configs.extend(json.loads((root / p).read_text(encoding="utf-8")) for p in manifest["hooks"])
    for tool in ("Bash", "PowerShell", "Read", "mcp__tickets__lookup"):
        matches = [block for cfg in configs for block in cfg["hooks"].get("PostToolUseFailure", [])
                   if re.fullmatch(block["matcher"], tool)]
        assert len(matches) == 1
    assert "PostToolUseFailure" not in configs[0]["hooks"]
