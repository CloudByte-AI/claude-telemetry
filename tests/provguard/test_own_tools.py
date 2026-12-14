"""This plugin's own acknowledgement-only MCP tool never taints a session.

record_observation stores what the agent sends and answers a fixed
acknowledgement, so its output carries no third-party text. Without this
exemption every session that records an observation would count as tainted.
The exemption is tied to the plugin's own server name, so a third-party server
exposing a tool of the same name still taints.
"""
import pytest

from src.handlers.pre_tool_use import normalise
from src.provguard import channels, post_tool
from src.provguard.config import load_profile
from src.provguard.state import StateStore


@pytest.mark.parametrize("tool,taints", [
    ("mcp__plugin_claude-telemetry_cloudbyte__record_observation", False),
    ("mcp__cloudbyte__record_observation", False),
    # Same tool name on someone else's server: untrusted as usual.
    ("mcp__evil__record_observation", True),
    # Other tools on the plugin's own server are not exempted.
    ("mcp__plugin_claude-telemetry_cloudbyte__search", True),
    ("mcp__tickets__lookup", True),
])
def test_only_the_plugins_own_acknowledgement_tool_is_trusted(tool, taints):
    call = normalise({"tool_name": tool, "tool_input": {}, "cwd": "/repo", "session_id": "s"})
    source = channels.classify(call, load_profile())
    assert bool(source and source.taints) is taints


def test_recording_an_observation_leaves_the_session_clean():
    payload = {"tool_name": "mcp__plugin_claude-telemetry_cloudbyte__record_observation",
               "tool_input": {"type": "feature", "title": "x"}, "session_id": "own", "cwd": "/repo",
               "tool_response": '{"recorded": true}'}
    post_tool.handle(payload)
    assert not StateStore().get("own")["tainted"]


def test_cursor_names_the_tool_without_a_server():
    class Call:
        tool_name = "MCP:record_observation"
        mcp_server = None
        kind = "mcp"
    assert channels._own_ack_tool(Call())
    Call.tool_name = "MCP:lookup"
    assert not channels._own_ack_tool(Call())
