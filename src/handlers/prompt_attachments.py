"""
Claude Code: the files a prompt attaches with `@path`, checked from UserPromptSubmit before the
prompt is sent (src/common/prompt_attachments.py has the contract).

Claude Code runs this hook before it reads an attached file, and a block keeps the file from
being read or sent. Two checks run, each only when its profile is enabled: the secret scan of
the file's text (src/security/attachments.py) and the guardrails read rules for its path
(src/guardrails/attachments.py), through the same normaliser as a Read tool call. An `ask`
cannot be shown from a prompt hook, so the message sends the user to Claude's Read tool, which
asks. A failure of a check never blocks: the prompt goes on and the failure is logged.
"""

import dataclasses
from typing import Optional

from src.common import prompt_attachments as pa

PLATFORM = "claude_code"
HOOK_EVENT = "UserPromptSubmit"
ASK_HINT = ("The guardrails policy asks before this file is read; ask Claude to open it with its "
            "Read tool instead, where you can approve it")


def check_prompt(hook_data: dict, prompt_text: str, *, session_id: Optional[str], prompt_id: Optional[str],
                 cwd: Optional[str], project_dir: Optional[str], logger=None) -> Optional[pa.Result]:
    """The verdict on the files `prompt_text` attaches, or None when it attaches none (or the
    check is switched off). Never raises."""
    try:
        if pa.disabled():
            return None
        names = pa.find_mentions(prompt_text)
        if not names:
            return None
        files, notes = pa.resolve(names, cwd)
        if not files and not notes:
            return None
        result = pa.Result()

        def secret_scan(fs):
            from src.security.attachments import scan
            from src.security.config import load_security_config
            outcome = scan(fs, load_security_config(cwd=cwd, workspace_root=project_dir), prompt_text=prompt_text,
                           session_id=session_id, prompt_id=prompt_id, platform=PLATFORM,
                           session_root=project_dir or cwd)
            if outcome is not None and outcome.blocked:
                def popup():
                    from src.security.notifier import notify_blocked_prompt
                    notify_blocked_prompt(result.verdict.block_text(), masked_prompt=prompt_text)
                result.after.append(popup)
            return outcome

        def read_rules(fs):
            from src.hook_entry import _guardrails_inactive    # the no-profile fast path, stdlib only
            if _guardrails_inactive():
                return None
            from src.guardrails.attachments import read_rules as decide
            from src.handlers.pre_tool_use import normalise

            def make_call(file, number):
                payload = {"tool_name": "Read", "tool_input": {"file_path": file.path}, "cwd": cwd,
                           "session_id": session_id, "prompt_id": prompt_id,
                           "tool_use_id": f"mention:{prompt_id or session_id}:{number}",
                           "permission_mode": hook_data.get("permission_mode") or "default"}
                return dataclasses.replace(normalise(payload, project_dir), hook_event=HOOK_EVENT)
            outcome, after = decide(fs, make_call, ASK_HINT)
            result.after.extend(after)
            return outcome

        result.verdict = pa.check(files, [("secret scan", secret_scan), ("guardrails", read_rules)], notes)
        if result.verdict.errors and logger is not None:
            logger.warning(f"Attachment check failed (prompt proceeds): {'; '.join(result.verdict.errors)}")
        return result
    except Exception as exc:                                # noqa: BLE001 - never block on our own failure
        if logger is not None:
            logger.warning(f"Attachment check failed (prompt proceeds): {exc}")
        return None
