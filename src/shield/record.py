"""Shield events, through the Guardrails event spool (src/guardrails/spool.py).

The spool is drained into TOOL_GUARDRAIL_EVENT and uploaded by the sync agent
with every other Guardrails event. Shield rows:

  operation       content.injection, or content.unscreened when the check could not run
  action          always "allow": the server turns deny and ask rows into "blocked" and
                  "asked" notifications, and a shield hit is neither
  rule_id         shield.<outcome>: observed | warned | removed | withheld | blocked_source | unscreened
  matcher_id      shield.<level>: uncertain | injection | severe
  target          the source reference (mcp:<server>, web:<host>, shell:<command>, file:<path>, ...)
  evidence        "types=a,b; layers=pattern,request; leaves=1; judge=none". Never the
                  suspect text: it stays on the machine.
  decision_source shield
"""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)

_ALERT = {"severe": "critical", "injection": "warn", "uncertain": "info"}


def evidence(verdict) -> str:
    layers = ",".join(dict.fromkeys(h.layer for h in verdict.hits)) or "none"
    leaves = len({h.leaf for h in verdict.hits})
    types = ",".join(verdict.types) or "none"
    return f"types={types}; layers={layers}; leaves={leaves}; judge={verdict.judged or 'none'}"[:256]


def record(call, *, outcome: str, level: str, target: str | None, verdict=None, reason: str,
           policy=None, operation: str = "content.injection", eval_ms: float = 0.0) -> bool:
    """Spool one shield event. Never raises."""
    try:
        from src.guardrails.decision import ALLOW, Decision
        from src.guardrails.spool import append_event
        decision = Decision(
            action=ALLOW,
            reason=reason[:500],
            alert_level=_ALERT.get(level, "info"),
            operation=operation,
            matcher_id=f"shield.{level}",
            rule_id=f"shield.{outcome}",
            profile_hash=getattr(policy, "fingerprint", None) or None,
            source="shield",
            target=(target or "")[:500] or None,
            evidence=evidence(verdict) if verdict is not None else None,
            command_name="shield",
            requires_audit=True,
            eval_ms=eval_ms,
        )
        return bool(append_event(decision, call))
    except Exception as exc:
        logger.warning("injection shield event not recorded: %s", exc)
        return False
