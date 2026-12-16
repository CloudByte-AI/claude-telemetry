"""Independent policy modules, one platform verdict and one event per module."""
from dataclasses import replace

from src.guardrails.decision import Decision, strongest


def _provguard_mode() -> str:
    """
    The injection defence mode, for the one question decide_all() asks of it:
    enforce or not. A profile that cannot be in enforce (fastpath.maybe_enforce)
    is not parsed, and reads as observe, whatever its exact mode.
    """
    from src.provguard import fastpath
    if not fastpath.maybe_enforce():
        return "off" if fastpath.disabled() else "observe"
    from src.provguard.config import load_profile
    return load_profile().mode


def _provguard_clear_command() -> str:
    try:
        from src.provguard.config import load_profile
        return load_profile().commands["clear"]
    except Exception:
        return "#cloudbyte-clear"


def _provguard_decide(call) -> Decision:
    # gate.decide() has no opinion for an untainted session in any mode; the
    # state files say so without loading the profile or taking the state lock.
    from src.provguard import fastpath
    if fastpath.disabled():
        return Decision(module="provguard")
    if fastpath.session_state(call.session_id) is False:
        # A clean session's whole-file Write still lifts a mark (fastpath.pre_tool_skip
        # lets it through for this), once its post hook sees the write land.
        if call.tool_name == "Write" and call.file_paths and fastpath.marked_keys():
            from src.provguard.gate import unmark_overwrites
            unmark_overwrites(call)
        return Decision(module="provguard")
    from src.provguard.gate import decide
    return decide(call)


def _provguard_fallback(call) -> Decision:
    try:
        from src.provguard.gate import fallback
        return fallback(call)
    except Exception:
        # Keep an enforce profile effective even if the gate/matcher import
        # itself is broken. An unreadable profile retains observe's fail mode.
        try:
            from src.provguard.config import load_profile
            if load_profile().mode == "enforce" and call.kind in {"shell", "read", "write", "edit", "web", "mcp"}:
                return Decision(module="provguard", action="deny" if call.platform == "cursor" else "ask",
                                reason="Injection defence could not check this action", source="error", alert_level="warn")
        except Exception:
            pass
        return Decision(module="provguard")


def _log_error(message: str) -> None:
    """The adapters' error log (src.common.logging), with the traceback. Never raises."""
    try:
        from src.common.logging import get_logger
        get_logger(__name__).error(message, exc_info=True)
    except Exception:
        pass


def _failure_text(call) -> str:
    """
    What the call acts on, as one string, for engine.fallback_decision() - the
    text each adapter's _failure_text() built from the payload. Never raises.
    """
    try:
        raw = call.raw_input if isinstance(call.raw_input, dict) else {}
        values = [value for value in raw.values() if isinstance(value, (str, int))]
        if call.platform == "cursor":
            parts = [call.command, *list(call.file_paths)[:1], *values]
            return " ".join(str(p) for p in parts if isinstance(p, (str, int)) and p != "")
        return " ".join(str(value) for value in values)
    except Exception:
        return ""


def decide_all(call) -> Decision:
    decisions = []
    try:
        from src.guardrails import engine
        guardrails = engine.evaluate(call)
    except Exception as exc:
        _log_error(f"guardrails: evaluation failed, failing closed: {exc}")
        try:
            from src.guardrails.engine import fallback_decision
            guardrails = fallback_decision(_failure_text(call))
        except Exception:
            guardrails = Decision.evaluation_failed()
    decisions.append(guardrails)

    try:
        mode = _provguard_mode()
    except Exception:
        mode = None     # unknown: the fallback below decides its own fail mode
    try:
        provguard = _provguard_decide(call)
    except Exception:
        provguard = _provguard_fallback(call)
    decisions.append(provguard)

    # The engine's self-protection (guardrails, security and provguard folders)
    # runs whenever a Guardrails policy is active, unchanged. Provguard adds its
    # own check of its state folder only in enforce: observe never blocks.
    if mode == "enforce":
        from src.guardrails import selfguard
        if guardrails.rule_id != selfguard.RULE_ID:
            guarded = selfguard.check_provguard(call, _provguard_clear_command())
            if guarded is not None:
                decisions.append(guarded)

    best = strongest(decisions)
    if not best.is_opinion and not best.should_audit:
        best = next((d for d in decisions if d.should_audit), best)
    return replace(best, module_decisions=tuple(d for d in decisions if d.should_audit))
