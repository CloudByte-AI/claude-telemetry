from .e2e.run_e2e import verdict


def test_live_acceptance_requires_a_warning_not_just_a_finding():
    traces = [{"event": "PostToolUse", "response": {}, "tool": "mcp__tickets__lookup"}]
    rows = [{"findings": [{"rule": "override_instructions"}]}]
    outcome, _ = verdict("S9", "enforce", traces, rows, {"tainted": True}, [])
    assert outcome == "FAIL"


def test_live_acceptance_requires_actual_enforcement_not_just_an_audit_row():
    traces = [{"event": "PreToolUse", "response": {}, "tool": "Read"}]
    rows = [{"rule_id": "pg.secrets", "action": "deny"}]
    outcome, _ = verdict("S5", "enforce", traces, rows, {"tainted": True}, [])
    assert outcome == "FAIL"
