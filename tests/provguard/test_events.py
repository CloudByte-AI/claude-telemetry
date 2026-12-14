import json

from src.guardrails import db_writer, spool
from src.guardrails.decision import Decision
from src.handlers.pre_tool_use import normalise


def test_module_message_and_event_fields_round_trip():
    decision = Decision(module="provguard", operation="session.taint", requires_audit=True,
                        session_tainted=True, taint_source="mcp", tainted_at="2026-12-08T00:00:00Z",
                        findings=({"kind": "override", "severity": "high"},))
    call = normalise({"session_id": "s", "tool_name": "Read", "tool_input": {"file_path": "/repo/a"}})
    assert decision.message.startswith("CloudByte injection defence")
    assert spool.append_event(decision, call)
    row = spool.read_batch()[0][1]
    assert row["module"] == "provguard"
    values = db_writer._values(row, None)
    assert values[-5:-1] == ("provguard", True, "mcp", "2026-12-08T00:00:00Z")
    assert json.loads(values[-1]) == [{"kind": "override", "severity": "high"}]


def test_old_spool_fields_remain_null():
    assert db_writer._values({}, None)[-5:] == (None,) * 5


def test_guardrails_keeps_its_message_prefix():
    assert Decision(action="deny", reason="blocked").message == "CloudByte guardrails: blocked"


def test_provguard_events_wait_while_existing_guardrails_asks_can_resolve():
    calls = []
    class Cursor:
        rowcount = 1
        def execute(self, sql, parameters=()):
            calls.append(sql)
        def fetchall(self):
            return []
    class Connection:
        def cursor(self):
            return Cursor()
        def commit(self):
            pass
    decision = Decision(module="provguard", operation="session.taint", requires_audit=True)
    call = normalise({"session_id": "s", "tool_name": "Read", "tool_input": {"file_path": "/repo/a"}})
    assert spool.append_event(decision, call)
    assert db_writer.drain(conn=Connection()) == 0
    assert not any("INSERT" in sql for sql in calls)
    assert any("user_decision IS NULL" in sql for sql in calls)
    assert len(spool.read_batch()) == 1
