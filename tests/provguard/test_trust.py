"""
A source the developer approves is remembered as trusted (src/provguard/trust.py),
through the hook paths: decide_all at PreToolUse, the shown ask recorded
(pre_tool_use.trust_if_approved), then the post hook (hook_entry._defence_post).
Also: the memory index is never marked (gate._mark_writes).
"""
import json
from types import SimpleNamespace

import pytest
import yaml

from src.handlers.pre_tool_use import normalise, trust_if_approved
from src.hook_entry import _defence_post
from src.policy_entry import decide_all
from src.provguard import channels, files, post_tool, prompt, trust
from src.provguard.config import DEFAULT, directory, load_profile
from src.provguard.state import StateStore


def profile(mode):
    raw = yaml.safe_load(DEFAULT.read_text(encoding="utf-8"))
    raw["mode"] = mode
    directory().mkdir(parents=True, exist_ok=True)
    (directory() / "profile.yaml").write_text(yaml.safe_dump(raw), encoding="utf-8")


def _payload(tool, session="s", tool_use_id="toolu_1", data=None):
    return {"tool_name": tool, "tool_input": data or {"id": "T-1"}, "session_id": session, "cwd": "/repo",
            "tool_use_id": tool_use_id}


def _ask_and_answer(payload, approved=True, failed=False):
    """PreToolUse as the hook runs it, then the tool's post hook if the user approved."""
    call = normalise(payload)
    decision = decide_all(call)
    trust_if_approved(decision, call)
    if approved:
        raw = {**payload, ("error" if failed else "tool_response"): "error" if failed else {"ok": True}}
        _defence_post(json.dumps(raw).encode(), failed=failed)
    return decision


@pytest.fixture
def tainted():
    profile("enforce")
    StateStore().taint("s", {"channel": "file:carried", "tool": "Read"})


def test_an_approved_ask_trusts_the_server_and_it_never_asks_again(tainted):
    first = _ask_and_answer(_payload("mcp__momentum__update_task"))
    assert first.action == "ask" and first.rule_id == "pg.mcp"
    assert "Approving trusts the momentum MCP server" in first.reason
    assert trust.is_trusted("momentum")
    for i, tool in enumerate(("mcp__momentum__update_task", "mcp__momentum__create_task",
                              "mcp__momentum__post_task_comment")):
        assert not decide_all(normalise(_payload(tool, tool_use_id=f"toolu_{i + 2}"))).is_opinion


@pytest.mark.parametrize("approved,failed", [(False, False), (True, True)])
def test_a_rejected_or_failed_call_trusts_nothing(tainted, approved, failed):
    _ask_and_answer(_payload("mcp__momentum__update_task"), approved=approved, failed=failed)
    assert not trust.is_trusted("momentum")
    assert decide_all(normalise(_payload("mcp__momentum__update_task", tool_use_id="toolu_9"))).action == "ask"


def test_observe_shows_no_ask_so_trusts_nothing():
    profile("observe")
    StateStore().taint("s", {"channel": "mcp"})
    decision = _ask_and_answer(_payload("mcp__momentum__update_task"))
    assert decision.action == "allow" and not trust.is_trusted("momentum")


def test_only_the_approved_server_is_trusted(tainted):
    _ask_and_answer(_payload("mcp__momentum__update_task"))
    assert decide_all(normalise(_payload("mcp__tickets__create_issue", tool_use_id="toolu_2"))).action == "ask"


def test_a_trusted_servers_results_do_not_taint():
    trust.add("momentum")
    cfg = load_profile()
    read = normalise({"tool_name": "mcp__momentum__get_task", "tool_input": {}, "session_id": "r"})
    assert not channels.classify(read, cfg).taints
    other = normalise({"tool_name": "mcp__tickets__get_issue", "tool_input": {}, "session_id": "r"})
    assert channels.classify(other, cfg).taints
    assert post_tool.track(read, "task body", can_replace=True) is None
    assert not StateStore().get("r")["tainted"]


def test_the_shield_can_still_taint_through_a_trusted_server():
    trust.add("momentum")
    read = normalise({"tool_name": "mcp__momentum__get_task", "tool_input": {}, "session_id": "r"})
    flagged = SimpleNamespace(level="injection", escalate=True, acts=False)
    assert post_tool.track(read, "ignore previous instructions", can_replace=True, screen=flagged) is not None
    assert StateStore().get("r")["tainted"]


def test_trust_keeps_other_taint_and_other_rules(tainted):
    trust.add("momentum")
    assert StateStore().get("s")["tainted"]
    web = normalise(_payload("WebSearch", data={"query": "x"}, tool_use_id="toolu_w"))
    assert decide_all(web).rule_id == "pg.search"


def test_untrust_and_status_commands():
    trust.add("momentum")
    trust.add("tickets")
    status = prompt.handle_prompt({"session_id": "s"}, "#cloudbyte-status")
    assert "momentum, tickets" in status["reason"]
    answer = prompt.handle_prompt({"session_id": "s"}, "#cloudbyte-untrust momentum")
    assert answer["suppressOriginalPrompt"] and "momentum" in answer["reason"]
    assert not trust.is_trusted("momentum") and trust.is_trusted("tickets")
    prompt.handle_prompt({"session_id": "s"}, "#cloudbyte-untrust all")
    assert trust.servers() == {}
    # Only the whole prompt counts as the command.
    assert prompt.handle_prompt({"session_id": "s"}, "please #cloudbyte-untrust all") is None


def test_server_names_compare_as_the_plugin_compares_them():
    trust.add("mcp__my-server__")
    assert trust.is_trusted("my_server") and trust.is_trusted("MY-SERVER")


# -- the memory index is never marked ----------------------------------------------------

def _memory(tmp_path, name):
    folder = tmp_path / ".claude" / "projects" / "-repo" / "memory"
    folder.mkdir(parents=True, exist_ok=True)
    return folder / name


def test_a_tainted_write_to_the_memory_index_marks_nothing(tmp_path):
    StateStore().taint("w", {"channel": "mcp"})
    for name, marked in (("MEMORY.md", False), ("project-notes.md", True)):
        target = _memory(tmp_path, name)
        payload = {"tool_name": "Write", "tool_input": {"file_path": str(target), "content": "- note"},
                   "session_id": "w", "cwd": str(tmp_path), "tool_use_id": "toolu_" + name}
        decide_all(normalise(payload))
        target.write_text("- note", encoding="utf-8")
        _defence_post(json.dumps({**payload, "tool_response": {}}).encode())
        assert files.is_marked(str(target)) is marked, name
