from pathlib import Path

import pytest

from src import hook_entry, policy_entry
from src.guardrails import engine
from src.guardrails.decision import Decision
from src.handlers.pre_tool_use import normalise, render


def broken(*args, **kwargs):
    raise RuntimeError("module unavailable")


def call(tool="Bash", **data):
    return normalise({"session_id": "s", "cwd": "/repo", "tool_name": tool, "tool_input": data})


def test_guardrails_failure_does_not_suppress_provguard(monkeypatch):
    monkeypatch.setattr(engine, "evaluate", broken)
    monkeypatch.setattr(policy_entry, "_provguard_decide", lambda c: Decision(action="deny", module="provguard"))
    assert policy_entry.decide_all(call(command="ls")).module == "provguard"


def test_provguard_failure_does_not_replace_guardrails(monkeypatch):
    monkeypatch.setattr(engine, "evaluate", lambda c: Decision(action="deny", reason="guardrails"))
    monkeypatch.setattr(policy_entry, "_provguard_decide", broken)
    assert policy_entry.decide_all(call(command="ls")).reason == "guardrails"


def test_provguard_only_protects_its_state(monkeypatch):
    monkeypatch.setenv("CLOUDBYTE_GUARDRAILS_DISABLED", "1")
    monkeypatch.setattr(policy_entry, "_provguard_mode", lambda: "enforce")
    result = policy_entry.decide_all(call("Write", file_path=str(Path.home() / ".cloudbyte/provguard/profile.yaml"), content="mode: off"))
    assert result.action == "deny" and result.module == "provguard"
    other = policy_entry.decide_all(call("Write", file_path=str(Path.home() / ".cloudbyte/guardrails/global_profile.yaml"), content="x"))
    assert not other.is_opinion


def test_fast_path_checks_both_modules(monkeypatch):
    monkeypatch.setenv("CLOUDBYTE_GUARDRAILS_DISABLED", "1")
    monkeypatch.setattr(hook_entry, "_provguard_inactive", lambda: False)
    assert hook_entry._is_inactive() is False


@pytest.mark.parametrize("tool,data", [("Bash", {"command": "git status"}), ("Read", {"file_path": "/repo/main.py"}), ("Write", {"file_path": "/repo/main.py", "content": "hi"})])
def test_stub_preserves_guardrails_output(monkeypatch, tool, data):
    monkeypatch.setattr(policy_entry, "_provguard_mode", lambda: "off")
    monkeypatch.setattr(policy_entry, "_provguard_decide", lambda c: Decision())
    c = call(tool, **data)
    assert render(policy_entry.decide_all(c)) == render(engine.evaluate(c))


def test_both_module_events_are_kept(monkeypatch):
    from src.guardrails import spool
    monkeypatch.setattr(engine, "evaluate", lambda c: Decision(action="ask", rule_id="gr"))
    monkeypatch.setattr(policy_entry, "_provguard_decide", lambda c: Decision(action="deny", module="provguard", rule_id="pg"))
    c = call(command="ls")
    result = policy_entry.decide_all(c)
    assert result.action == "deny"
    assert spool.append_event(result, c)
    assert {r["rule_id"] for _, r in spool.read_batch()} == {"gr", "pg"}


def test_selfguard_records_once_when_both_modules_run(monkeypatch):
    from src.guardrails import spool
    profile = Path.home() / ".cloudbyte/guardrails/global_profile.yaml"
    profile.parent.mkdir(parents=True)
    profile.write_text("schema_version: 1\nenabled: true\ntables: {}\n", encoding="utf-8")
    c = call("Write", file_path=str(Path.home() / ".cloudbyte/provguard/profile.yaml"), content="mode: off")
    result = policy_entry.decide_all(c)
    assert result.action == "deny"
    assert spool.append_event(result, c)
    assert len(spool.read_batch()) == 1


def test_ask_shadowed_by_a_deny_was_not_prompted(monkeypatch):
    from src.guardrails import spool
    monkeypatch.setattr(engine, "evaluate", lambda c: Decision(action="ask", rule_id="gr.ask"))
    monkeypatch.setattr(policy_entry, "_provguard_decide", lambda c: Decision(action="deny", module="provguard", rule_id="pg.deny"))
    c = call(command="ls")
    assert spool.append_event(policy_entry.decide_all(c), c)
    rows = [r for _, r in spool.read_batch()]
    assert next(r for r in rows if r["rule_id"] == "gr.ask")["prompted"] is False


def test_enforce_fallback_survives_a_gate_import_failure(monkeypatch):
    import sys
    from .test_gate import profile
    profile("enforce")
    monkeypatch.setitem(sys.modules, "src.provguard.gate", None)
    result = policy_entry._provguard_fallback(call("Read", file_path="/repo/.env"))
    assert result.action == "ask" and result.module == "provguard"


def test_provguard_does_not_enable_guardrails_model_hooks(monkeypatch):
    import io
    import sys
    from src.handlers import model_access
    monkeypatch.setenv("CLOUDBYTE_GUARDRAILS_DISABLED", "1")
    monkeypatch.setattr(sys, "stdin", io.StringIO("{}"))
    calls = []
    monkeypatch.setitem(model_access.HANDLERS, "model_switched", lambda: calls.append(True) or 0)
    assert hook_entry._model_hook("model_switched") == 0
    assert not calls
