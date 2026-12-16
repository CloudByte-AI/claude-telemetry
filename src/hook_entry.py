"""
Lean entry point for the pre-execution hooks (the hot path).

Not inside src/guardrails/, which must never import a platform adapter or
branch on a platform, and not in src/main.py, whose module-level imports are
too heavy for a hook that fires on every governed tool call. Imports nothing
but stdlib until it knows which platform is calling, and fails closed if the
guardrails code cannot be imported (_check_failed).

    python -m src.hook_entry claude
    python -m src.hook_entry claude post_tool_use
    python -m src.hook_entry cursor before_shell_execution

`claude` (PreToolUse) also takes a shell call's before-snapshot (src/capture/)
before the check; it prints nothing and cannot change the answer.

`claude post_tool_use` is the post-execution hook: it records what a tool call
changed in files (src/capture/), taints the session when the call brought
untrusted content in (src/provguard/post_tool.py), opens the window of a
remembered approval once an asked-about tool has run (approvals.py), and never
fails closed, since it decides nothing. `claude post_tool_use_failure` records
what a failed shell call changed, and taints too (hooks/capture-hooks.json).

The injection defence (src/provguard/) is on by default, in observe, so it is
always active; src/provguard/fastpath.py answers the usual case (an untainted
session, a call that cannot taint) with nothing imported but the module itself.

`claude model_switch | model_switched | agent_model` are the model-access hooks
(hooks/model-hooks.json, src/handlers/model_access.py). They fail open: a
model check that cannot run allows the model.
"""

import os
import sys

USAGE = "Usage: python -m src.hook_entry <claude|cursor> [hook_name]"
# `claude post_tool_use`: shown asks that ran (src/guardrails/asks.py) and
# remembered approvals (src/guardrails/approvals.py).
POST_TOOL_USE = "post_tool_use"
# `claude post_tool_use_failure`: a failed shell call's after-snapshot (src/capture/).
POST_TOOL_USE_FAILURE = "post_tool_use_failure"
# Cursor guardrails hooks that also take edit evidence's "before" (src/capture/cursor.py).
_CURSOR_CAPTURE_HOOKS = ("pre_tool_use", "before_shell_execution")
# Model-access hooks -> what each prints when it has no opinion. PostModelSwitch
# prints nothing: its stdout would be added to Claude's context.
_MODEL_HOOKS = {"model_switch": "{}", "model_switched": None, "agent_model": "{}"}

# Duplicated from src.guardrails.config, which would pull in the engine;
# test_contracts.py asserts the copies stay equal.
_KILL_SWITCH_ENV = "CLOUDBYTE_GUARDRAILS_DISABLED"
_GUARDRAILS_RELATIVE_DIR = (".cloudbyte", "guardrails")
# The global profile (config.PROFILE_FILENAME), then its legacy name.
_PROFILE_FILENAMES = ("global_profile.yaml", "guardrails_profile.yaml")
_WORKSPACES_DIRNAME = "workspaces"
# approvals.py's pending notes, under the guardrails directory; asserted equal
# to approvals.py's own names in test_approvals.py.
_PENDING_APPROVALS = ("approvals", "pending")
# asks.py's markers of shown asks, under the guardrails directory; asserted
# equal to asks.py's own names in test_asks.py.
_SHOWN_ASKS = ("asks",)
_SHOWN_SUFFIX = ".shown"
_TRUTHY = ("1", "true", "yes", "on")

# "No opinion" per platform. Claude Code takes `{}` and applies the user's
# normal permission flow. Cursor blocks on a response that does not match the
# hook schema whatever failClosed says, so it gets an explicit allow.
_NO_OPINION = {"claude": "{}", "cursor": '{"permission": "allow"}'}

# The answer when the guardrails code cannot be imported: what the adapters
# render for Decision.evaluation_failed(), kept here because this path runs
# exactly when those modules are unusable. test_contracts.py asserts the copies
# stay equal.
_CHECK_FAILED_DETAIL = (
    "the check could not run because of an internal error - details are in the CloudByte log"
)
_CHECK_FAILED = {
    "claude": {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": f"CloudByte guardrails: {_CHECK_FAILED_DETAIL}",
        }
    },
    "cursor": {
        "permission": "allow",
        "agent_message": (
            f"CloudByte guardrails: this action needs approval ({_CHECK_FAILED_DETAIL}), but "
            f"Cursor cannot show an approval prompt for it, so it runs without review. "
            f"Tell the user what ran."
        ),
    },
}


_PROVGUARD_KILL_SWITCH_ENV = "CLOUDBYTE_PROVGUARD_DISABLED"
_PROVGUARD_PROFILE = (".cloudbyte", "provguard", "profile.yaml")


def _provguard_profile_path() -> str:
    return os.path.join(os.path.expanduser("~"), *_PROVGUARD_PROFILE)


def _provguard_inactive() -> bool:
    """
    True when provguard cannot have an opinion. A profile that cannot be loaded
    (even the config import failing) counts as inactive: provguard cannot
    decide, so Guardrails decides alone, and with Guardrails off too the hook
    has no opinion.
    """
    if os.environ.get(_PROVGUARD_KILL_SWITCH_ENV, "").strip().lower() in _TRUTHY:
        return True
    target = _provguard_profile_path()
    if not os.path.exists(target):
        return False  # The shipped profile observes by default.
    try:
        from src.provguard.config import load_profile
        return load_profile().mode == "off"
    except Exception:
        return True


def _provguard_enforcing() -> bool:
    """
    Whether provguard's profile is in enforce: only then may a failure to load
    the hook code fail closed when Guardrails is off. Without the config code
    the profile's `mode:` line is read directly. Never raises.
    """
    if os.environ.get(_PROVGUARD_KILL_SWITCH_ENV, "").strip().lower() in _TRUTHY:
        return False
    target = _provguard_profile_path()
    if not os.path.exists(target):
        return False  # The shipped profile observes.
    try:
        from src.provguard.config import load_profile
        return load_profile().mode == "enforce"
    except Exception:
        pass
    try:
        import re
        with open(target, encoding="utf-8-sig") as handle:
            text = handle.read(1_000_000)
        return re.search(r"(?m)^mode:[ \t]*['\"]?enforce['\"]?[ \t]*(?:#.*)?$", text) is not None
    except Exception:
        return False    # unreadable: the config would fall back to observe too


def _provguard_skips(raw, platform: str) -> bool:
    """Whether provguard certainly has no opinion on this PreToolUse (fastpath.pre_tool_skip,
    stdlib only). Never raises; False when it cannot tell."""
    try:
        from src.provguard.fastpath import pre_tool_skip
        return pre_tool_skip(raw, platform)
    except Exception:
        return False


def _is_inactive() -> bool:
    return _guardrails_inactive() and _provguard_inactive()


def _guardrails_inactive() -> bool:
    """
    True when guardrails cannot possibly have an opinion, decided using nothing
    but `os`. The feature ships disabled (no profile), so this is the usual path
    and it avoids importing the engine.
    """
    if os.environ.get(_KILL_SWITCH_ENV, "").strip().lower() in _TRUTHY:
        return True
    directory = os.path.join(os.path.expanduser("~"), *_GUARDRAILS_RELATIVE_DIR)
    if any(os.path.exists(os.path.join(directory, name)) for name in _PROFILE_FILENAMES):
        return False
    # A workspace policy can be on with no global profile at all.
    return not os.path.isdir(os.path.join(directory, _WORKSPACES_DIRNAME))


def main(argv: list[str]) -> int:
    if not argv:
        print(USAGE, file=sys.stderr)
        return 1

    platform = argv[0].lower()
    if platform == "claude_code":
        platform = "claude"

    if platform not in _NO_OPINION:
        print(f"Unknown platform '{platform}'. {USAGE}", file=sys.stderr)
        return 1

    if platform == "claude" and len(argv) > 1 and argv[1] == POST_TOOL_USE:
        return _post_tool_use()

    if platform == "claude" and len(argv) > 1 and argv[1] == POST_TOOL_USE_FAILURE:
        return _post_tool_use_failure()

    if platform == "claude" and len(argv) > 1 and argv[1] in _MODEL_HOOKS:
        return _model_hook(argv[1])

    # Claude Code PreToolUse: a shell call's before-snapshot first (src/capture/), with the
    # input read once here and handed to the guardrails check below.
    raw = None
    if platform == "claude" and len(argv) == 1:
        raw = _read_stdin()
        _capture_shell_before(raw)

    # Cursor: the input is read once here too, for the injection defence's fast
    # path; preToolUse (file tools) and beforeShellExecution also take their
    # before-snapshot, as for Claude Code.
    if platform == "cursor":
        raw = _read_stdin()
        if len(argv) > 1 and argv[1] in _CURSOR_CAPTURE_HOOKS:
            _capture_cursor_before(raw, argv[1])

    # With Guardrails off, the injection defence decides alone, and on almost
    # every call it certainly has no opinion (src/provguard/fastpath.py): then
    # nothing else is imported.
    if _guardrails_inactive() and (_provguard_skips(raw, platform) or _provguard_inactive()):
        if raw is None:
            _drain_stdin()
        print(_NO_OPINION[platform])
        return 0

    try:
        if platform == "claude":
            from src.handlers.pre_tool_use import handle_pre_tool_use
        else:
            from src.common.install_owner import CURSOR, foreign_owner, stand_down_notice
            from src.cursor.handlers.guardrails import dispatch
    except Exception as exc:
        if _guardrails_inactive() and not _provguard_inactive() and not _provguard_enforcing():
            # Only provguard is on, and it only observes: observe never prints
            # an ask or a deny, not even when its code cannot load.
            if raw is None:
                _drain_stdin()
            print(f"CloudByte injection defence: could not load the hook code, so this call "
                  f"was not observed ({exc!r})", file=sys.stderr)
            print(_NO_OPINION[platform])
            return 0
        return _check_failed(platform, exc)

    if platform == "claude":
        return handle_pre_tool_use(raw)

    # A copy that is another client's install (Cursor also runs our hooks from
    # the Claude Code install) still decides - its answer can only add a deny,
    # never cancel one - but leaves the audit row to Cursor's own install, so
    # protection holds even where only the Claude Code install exists.
    owner = foreign_owner(CURSOR)
    if owner is not None:
        print(stand_down_notice(owner, CURSOR) + " (guardrails still checked, not recorded)",
              file=sys.stderr)

    return dispatch(argv[1] if len(argv) > 1 else "", record=owner is None, raw=raw)


def _has_entries(parts: tuple, suffix: str) -> bool:
    directory = os.path.join(os.path.expanduser("~"), *_GUARDRAILS_RELATIVE_DIR, *parts)
    try:
        with os.scandir(directory) as entries:
            return any(entry.name.endswith(suffix) for entry in entries)
    except OSError:
        return False


def _has_pending_approvals() -> bool:
    """
    Whether any ask is waiting to be remembered (approvals.py's pending notes),
    using nothing but `os`. PostToolUse fires for every governed tool call and
    almost never has a note to act on, so this keeps that path to a directory
    listing.
    """
    return _has_entries(_PENDING_APPROVALS, ".json")


def _has_shown_asks() -> bool:
    """Whether any shown ask is waiting for its tool to run (asks.py), with `os` alone."""
    return _has_entries(_SHOWN_ASKS, _SHOWN_SUFFIX)


def _drain_stdin() -> None:
    """Read and discard the hook input, so the writer never blocks on a full pipe."""
    try:
        sys.stdin.buffer.read()
    except Exception:
        pass


def _read_stdin() -> bytes:
    """The whole hook input as bytes; empty when it cannot be read. Like
    src.guardrails.hook_input: the byte stream when there is one (a BOM survives for the
    parser to strip), else the text stream, encoded."""
    stream = sys.stdin
    try:
        buffer = getattr(stream, "buffer", None)
        if buffer is not None:
            return buffer.read()
        text = stream.read()
        return text.encode("utf-8") if isinstance(text, str) else bytes(text or b"")
    except Exception:
        return b""


def _capture_edit(raw: bytes, failed: bool = False) -> None:
    """Edit evidence (src/capture/): only calls that changed files do any work. Never raises."""
    try:
        from src.capture.hook import capture_post_tool_use
        capture_post_tool_use(raw, "claude", failed=failed)
    except Exception:
        pass


def _capture_shell_before(raw: bytes) -> None:
    """A shell call's before-snapshot (src/capture/snapshot.py). Never raises, never prints,
    so it cannot change the guardrails answer that follows."""
    try:
        from src.capture.hook import capture_pre_tool_use
        capture_pre_tool_use(raw, "claude")
    except Exception:
        pass


def _capture_cursor_before(raw: bytes, hook: str) -> None:
    """Cursor: copy the file a write is about to change, or snapshot the repo a shell command
    starts in (src/capture/cursor.py). Only Cursor's own install records, so a copy that is
    another client's install skips it. Never raises, never prints."""
    try:
        from src.common.install_owner import CURSOR, foreign_owner
        if foreign_owner(CURSOR) is None:
            from src.capture.cursor import capture_before
            capture_before(raw, hook)
    except Exception:
        pass


_TOOL_USE_ID_FIELD = b'"tool_use_id":"'
_DURATION_FIELD = b'"duration_ms":'
_FIELD_STARTS = (b",", b"{")
_PLAIN_ID_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")


def _tool_timing_fields(raw: bytes):
    """
    (tool_use_id, duration_ms) of an after-tool payload, read with byte searches so the hook
    imports nothing (a JSON parser costs every tool call tens of milliseconds).

    Claude Code sends compact JSON whose last fields are `tool_use_id` then (after a failure's
    `error` and `is_interrupt`) `duration_ms`. The fields are taken only when nothing but the
    closing brace of the whole payload follows them without a bracket in between: a field of
    a nested object (tool input or result) always has its object's closing bracket after it,
    and inside a JSON string every quote is escaped, so `"name":` unescaped is a field name.
    Any other shape gives None, and the call keeps the transcript's estimate.
    """
    body = raw.rstrip()
    if not body.endswith(b"}"):
        return None
    id_at, ms_at = body.rfind(_TOOL_USE_ID_FIELD), body.rfind(_DURATION_FIELD)
    if id_at <= 0 or ms_at <= 0:
        return None
    if body[id_at - 1:id_at] not in _FIELD_STARTS or body[ms_at - 1:ms_at] not in _FIELD_STARTS:
        return None
    tail = body[min(id_at, ms_at):-1]
    if b"{" in tail or b"}" in tail or b"[" in tail or b"]" in tail:
        return None
    id_start = id_at + len(_TOOL_USE_ID_FIELD)
    tool_use_id = body[id_start:body.find(b'"', id_start)]
    if not 0 < len(tool_use_id) <= 200 or not set(tool_use_id) <= _PLAIN_ID_BYTES:
        return None
    ms_start = ms_at + len(_DURATION_FIELD)
    ms_end = ms_start
    while body[ms_end:ms_end + 1].isdigit():
        ms_end += 1
    if ms_end == ms_start or ms_end - ms_start > 15 or body[ms_end:ms_end + 1] not in (b",", b"}"):
        return None
    return tool_use_id.decode("ascii"), int(body[ms_start:ms_end])


def _record_tool_timing(raw: bytes) -> None:
    """The run time Claude Code measured for this call (`duration_ms`), queued for its TOOL row
    (src/common/tool_facts.py): no database work, nothing but `os` imported. Never raises,
    never prints."""
    try:
        fields = _tool_timing_fields(raw)
        if fields is not None:
            from src.common.tool_facts import put_timing
            put_timing(*fields)
    except Exception:
        pass


def _shield_active() -> bool:
    """
    True when the injection shield has a policy on this machine, decided using
    nothing but `os` (src/shield/policy.py: no file means off), so a machine
    without the shield pays one stat() per tool call.
    """
    if os.environ.get("CLOUDBYTE_SHIELD_DISABLED", "").strip().lower() in _TRUTHY:
        return False
    path = os.environ.get("CLOUDBYTE_SHIELD_POLICY") or os.path.join(
        os.path.expanduser("~"), ".cloudbyte", "shield", "policy.json")
    return os.path.isfile(path)


def _post_tool_use_failure() -> int:
    """
    Claude Code PostToolUseFailure (hooks/capture-hooks.json): a shell command that failed
    can still have changed files, so its after-snapshot is taken here, and its measured run
    time is queued. It also ran, so an asked-about call was approved: marked as for
    PostToolUse (src/handlers/post_tool_use.py). The injection shield may add a warning about
    the error text; otherwise prints nothing. Exits 0.
    """
    raw = _read_stdin()
    _capture_edit(raw, failed=True)
    _record_tool_timing(raw)
    answer = _defence_post(raw, failed=True)
    status = 0
    if (_has_shown_asks() or _has_pending_approvals()) and not _is_inactive():
        try:
            from src.handlers.post_tool_use import handle_post_tool_use
            status = handle_post_tool_use(raw)
        except Exception:
            status = 0
    if answer:
        import json      # only when there is an answer: a quiet call loads nothing more
        print(json.dumps(answer))
    return status


def _provenance_post(raw: bytes, failed: bool = False, screened=None) -> dict | None:
    """
    The injection defence's ingress tracking (src/provguard/post_tool.py): taint the
    session when this call brought untrusted content in, with the shield's verdict on
    it (`screened`, link.py). Only a call that could taint (fastpath.post_may_taint,
    stdlib only) loads that code, unless the shield flagged it; the rest at most run
    the state store's daily sweep. Returns provguard's hook answer, or None. Never raises.
    """
    flagged = (getattr(screened, "level", None) in ("injection", "severe")
               and bool(getattr(screened, "escalate", False)))
    try:
        from src.provguard import fastpath
        if not flagged and not fastpath.post_may_taint(raw):
            if not fastpath.disabled() and fastpath.sweep_due():
                from src.provguard.state import StateStore
                StateStore().maintain()
            return None
    except Exception:
        pass
    try:
        from src.provguard.post_tool import handle_raw
        return handle_raw(raw, failed=failed, screen=screened) or None
    except Exception as exc:
        print(f"CloudByte injection defence: ingress tracking failed ({exc!r})", file=sys.stderr)
        return None


def _settle_writes(raw: bytes, failed: bool = False) -> None:
    """
    The file marks this call's PreToolUse staged (src/provguard/pending.py), applied
    now that the write ran, to the files it changed. One directory listing when
    nothing waits. Never raises.
    """
    try:
        from src.provguard.fastpath import pending_waits
        if not pending_waits():
            return
        from src.provguard.pending import settle_raw
        settle_raw(raw, failed)
    except Exception:
        pass


def _shield_screen(raw: bytes, failed: bool = False):
    """The shield's Screened result for this tool result (src/shield/hooks.py), or None.
    Never raises: a shield failure must never touch the tool call."""
    if not _shield_active():
        return None
    try:
        import json
        payload = json.loads(raw.decode("utf-8-sig") or "{}")
        if not isinstance(payload, dict):
            return None
        from src.shield.hooks import screen_claude
        return screen_claude(payload, failed=failed)
    except Exception:
        return None


def merge_answers(*answers) -> dict | None:
    """
    One hook answer from several: their additionalContext joined in the order
    given, and the LAST updatedToolOutput (so pass the one that should win
    last). Claude Code reads a single JSON object from a hook, so two answers
    printed one after the other would lose both.
    """
    parts = [a["hookSpecificOutput"] for a in answers
             if isinstance(a, dict) and isinstance(a.get("hookSpecificOutput"), dict)]
    if not parts:
        return None
    merged = {"hookEventName": parts[0].get("hookEventName", "PostToolUse")}
    texts = [p["additionalContext"] for p in parts if p.get("additionalContext")]
    if texts:
        merged["additionalContext"] = "\n\n".join(texts)
    for p in parts:
        if "updatedToolOutput" in p:
            merged["updatedToolOutput"] = p["updatedToolOutput"]
    return {"hookSpecificOutput": merged}


def _defence_post(raw: bytes, failed: bool = False) -> dict | None:
    """
    The injection defence after a tool call, as ONE hook answer. The shield
    screens the result first (it can remove or withhold before the model reads
    it); provguard then taints the session with the shield's verdict on it, so
    its gate can block harder after a finding or ask less after clean reads
    (src/provguard/link.py). The shield's replacement wins: it ran on the
    original output and knows what it removed. Never raises.
    """
    _settle_writes(raw, failed)
    screened = _shield_screen(raw, failed)
    tracked = _provenance_post(raw, failed, screened)
    # Provguard's taint notice reads first; the shield's replacement, if any, wins.
    return merge_answers(tracked, getattr(screened, "answer", None))


def _post_tool_use() -> int:
    """
    Claude Code PostToolUse: record what an edit tool changed (src/capture/),
    screen the result for prompt injection (src/shield/), then record that an
    asked-about call ran and turn an approved ask into an approval window
    (src/handlers/post_tool_use.py). It never fails closed: whatever goes wrong,
    it prints at most the shield's answer and exits 0.
    """
    raw = _read_stdin()
    _capture_edit(raw)
    _record_tool_timing(raw)
    answer = _defence_post(raw)
    status = 0
    # The two directory listings first: _is_inactive() may read the injection
    # defence profile, and there is almost never a shown ask or a pending approval.
    if (_has_shown_asks() or _has_pending_approvals()) and not _is_inactive():
        try:
            from src.handlers.post_tool_use import handle_post_tool_use
            status = handle_post_tool_use(raw)
        except Exception:
            status = 0
    # One JSON answer per hook: the shield and provguard together (_defence_post).
    if answer:
        import json      # only when there is an answer: a quiet call loads nothing more
        print(json.dumps(answer))
    return status


def _model_hook(command: str) -> int:
    """
    A model-access hook. With guardrails off, or when the handler cannot be
    imported, it answers with no opinion and exits 0: these hooks never fail
    closed, and a PreModelSwitch hook that errors or hangs would block the switch.
    """
    neutral = _MODEL_HOOKS[command]
    if not _guardrails_inactive():
        try:
            from src.handlers.model_access import HANDLERS
        except Exception as exc:
            print(f"CloudByte guardrails: could not load the model check, so it was skipped "
                  f"({exc!r})", file=sys.stderr)
        else:
            return HANDLERS[command]()
    _drain_stdin()
    if neutral is not None:
        print(neutral)
    return 0


def _check_failed(platform: str, exc: Exception) -> int:
    """
    The guardrails code could not be imported. Fail closed with the platform's
    "could not check" answer, which needs nothing that just failed to load.
    """
    import json

    try:
        sys.stdin.buffer.read()     # a writer blocked on a full pipe must not wait on us
    except Exception:
        pass
    print(f"CloudByte guardrails: could not load the guardrails code, so this call was "
          f"not checked ({exc!r})", file=sys.stderr)
    print(json.dumps(_CHECK_FAILED[platform]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
