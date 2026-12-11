"""Write generic provenance events through the shared local spool."""
from src.guardrails.decision import Decision
from src.guardrails.spool import append_event


def fields(state):
    sources = state.get("sources", [])
    return dict(module="provguard", session_tainted=state["tainted"],
                taint_source=sources[0]["channel"] if sources else None,
                tainted_at=state.get("tainted_at"))


def record(call, state, operation, reason, findings=()):
    return append_event(Decision(operation=operation, reason=reason, source="policy",
                                 requires_audit=True, findings=tuple(findings), **fields(state)), call)
