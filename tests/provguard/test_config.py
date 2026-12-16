from src.provguard.config import load_profile, parse_profile, shared_lists
from src.handlers.pre_tool_use import normalise


def test_default_is_observe_with_execution_measured_only():
    cfg = load_profile()
    assert cfg.mode == "observe"
    assert {r.id for r in cfg.when_tainted} == {"pg.upload", "pg.secrets", "pg.control", "pg.instructions", "pg.script-write", "pg.download-exec", "pg.fetch", "pg.search", "pg.mcp", "pg.remote", "pg.exec"}
    assert all(not r.enforce for r in cfg.when_tainted if r.id == "pg.exec")


def test_invalid_profile_falls_back_to_observe(tmp_path):
    p = tmp_path / "profile.yaml"
    p.write_text("mode: enforce\nunknown: true", encoding="utf-8")
    cfg = load_profile(p)
    assert cfg.mode == "observe" and cfg.errors


def test_nested_unknown_keys_and_operations_are_rejected():
    import pytest
    for raw in ({"untrusted": {"whoops": True}}, {"when_tainted": [{"id": "x", "operation": "net.missing", "decision": "deny"}]}, {"detector": {"wat": True}}, {"mode": "enfroce"}):
        with pytest.raises(ValueError):
            parse_profile(raw)


def test_merged_guardrails_lists_are_read_even_with_guardrails_disabled(monkeypatch):
    from src.guardrails import engine
    from src.guardrails.config import GuardrailsProfile
    monkeypatch.setattr(engine, "load_policies", lambda c: [engine.Policy(GuardrailsProfile(mcp_allowlist=("tickets",))), engine.Policy(GuardrailsProfile(mcp_allowlist=("docs",), known_hosts=("example.org",)))])
    call = normalise({"tool_name": "Read", "tool_input": {}})
    assert shared_lists(call) == (("tickets", "docs"), ("example.org",))


def test_plain_yaml_off_is_a_mode_not_a_boolean(tmp_path):
    p = tmp_path / "profile.yaml"
    p.write_text("schema_version: 1\nmode: off\n", encoding="utf-8")
    cfg = load_profile(p)
    assert cfg.mode == "off" and not cfg.errors


def test_duplicate_yaml_keys_are_invalid(tmp_path):
    p = tmp_path / "profile.yaml"
    p.write_text("mode: enforce\nmode: observe\n", encoding="utf-8")
    cfg = load_profile(p)
    assert cfg.mode == "observe" and cfg.errors
