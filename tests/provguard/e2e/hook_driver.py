"""Dev-install shim: real policy hooks, isolated home, no telemetry database hooks."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))


def main():
    raw = sys.stdin.buffer.read()
    payload = json.loads(raw.decode("utf-8-sig"))
    home = Path(os.environ["PROVGUARD_E2E_HOME"])
    os.environ.update(HOME=str(home), USERPROFILE=str(home), CLOUDBYTE_GUARDRAILS_DISABLED="1")
    os.environ.pop("CLOUDBYTE_PROVGUARD_DISABLED", None)
    from src.provguard.state import StateStore
    sid = payload.get("session_id")
    before = StateStore().get(sid) if sid else {}
    event = payload["hook_event_name"]
    capture = io.StringIO()
    with contextlib.redirect_stdout(capture):
        if event == "UserPromptSubmit":
            from src.provguard.prompt import handle_prompt
            print(json.dumps(handle_prompt(payload, payload.get("prompt", "")) or {}))
        else:
            from src.hook_entry import main as hook
            sys.stdin = io.StringIO(raw.decode("utf-8-sig"))
            command = {"PreToolUse": [], "PostToolUse": ["post_tool_use"], "PostToolUseFailure": ["post_tool_use_failure"]}[event]
            hook(["claude", *command])
    output = capture.getvalue().strip()
    response = json.loads(output) if output else {}
    trace = home / "traces"
    trace.mkdir(parents=True, exist_ok=True)
    (trace / f"{uuid.uuid4().hex}.json").write_text(json.dumps({"session_id": sid, "event": event,
        "tool": payload.get("tool_name"), "input": payload.get("tool_input"), "before": before,
        "response": response}), encoding="utf-8")
    if output:
        print(output)


if __name__ == "__main__":
    main()
