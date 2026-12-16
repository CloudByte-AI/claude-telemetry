"""
The guardrails read rules for files a prompt attaches (src/common/prompt_attachments.py).

Attaching a file reads it, so each file is decided as a read of its path: the client adapter
builds the call with its own normaliser (`make_call`), and the engine decides as for any read.
A prompt hook can only block or allow, so `deny` and `ask` block the prompt; an `ask` is
recorded as not prompted (the user was told, not asked). An `allow` whose rule says `audit:
true` writes its audit row. Platform-neutral: the adapter supplies the call and the hint text.
"""

import dataclasses
from typing import Callable, List, Optional, Sequence, Tuple


def read_rules(files: Sequence, make_call: Callable[[object, int], object], ask_hint: str
               ) -> Tuple[Optional[object], List[Callable[[], None]]]:
    """(the files to block, the notices to show after the answer). Raises if the policies
    cannot be read; the caller treats that as a failed check (the prompt goes on)."""
    from src.common.prompt_attachments import Blocked, Outcome
    from src.guardrails.decision import ASK, DENY
    from src.guardrails.engine import evaluate

    outcome = Outcome()
    after: List[Callable[[], None]] = []
    for number, file in enumerate(files, start=1):
        call = make_call(file, number)
        decision = evaluate(call)
        if decision.action == ASK:
            decision = dataclasses.replace(decision, prompted=False)
            outcome.blocked.append(Blocked(file.label, f"{decision.reason_text}. {ask_hint}"))
        elif decision.action == DENY:
            outcome.blocked.append(Blocked(file.label, f"{decision.reason_text} (blocked by the guardrails policy)"))
        if decision.should_audit:
            try:
                from src.guardrails.spool import append_event
                append_event(decision, call)
            except Exception:                               # noqa: BLE001 - an audit failure never blocks
                pass
        if decision.is_opinion:
            after.append(_notice(decision, call))
    return outcome, after


def _notice(decision, call) -> Callable[[], None]:
    """The notification for one file. An `ask` blocked the prompt, so its notice reads as a
    block; the audit row keeps the ask, recorded as not prompted."""
    from src.guardrails.decision import ASK, DENY
    shown = dataclasses.replace(decision, action=DENY) if decision.action == ASK else decision

    def show() -> None:
        from src.guardrails.notify import notify_decision
        notify_decision(shown, call)
    return show
