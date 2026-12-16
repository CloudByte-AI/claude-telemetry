"""
Cursor: the files a prompt attaches, checked from beforeSubmitPrompt before the prompt is sent
(src/common/prompt_attachments.py has the contract).

Cursor lists them in the payload: `attachments` holds `{type, file_path}` entries. Entries of
type `file` are checked; `rule` entries (Cursor's own rule files) are not. Two checks run, each
only when its profile is enabled: the secret scan of the file's text (src/security/
attachments.py) and the guardrails read rules for its path (src/guardrails/attachments.py),
through the same normaliser as Cursor's read hook. Cursor shows no approval prompt, so an `ask`
blocks here like a `deny`. A failure of a check never blocks: the prompt goes on.
"""

import os
from typing import List, Optional

from src.common import prompt_attachments as pa

PLATFORM = "cursor"
ASK_HINT = ("The guardrails policy asks before this file is read, and Cursor cannot ask for "
            "approval here; leave it out of the prompt")


def attached_names(hook_data: dict, cwd: Optional[str]) -> List[str]:
    """The `file` attachments' paths, relative to `cwd` when inside it (so messages name them
    the way the user sees them)."""
    names = []
    entries = hook_data.get("attachments")
    for entry in entries if isinstance(entries, list) else []:
        if not (isinstance(entry, dict) and entry.get("type") == "file"):
            continue
        path = entry.get("file_path")
        if not isinstance(path, str) or not path.strip():
            continue
        from src.cursor.utils.hook_io import normalize_cwd
        path = normalize_cwd(path.strip())
        if cwd:
            try:
                relative = os.path.relpath(path, cwd)
                if not relative.startswith(".."):
                    path = relative.replace("\\", "/")
            except ValueError:
                pass                                        # another drive
        names.append(path)
    return names


def check_prompt(hook_data: dict, prompt_text: str, *, session_id: Optional[str], prompt_id: Optional[str],
                 cwd: Optional[str], workspace_roots: list, logger=None) -> Optional[pa.Result]:
    """The verdict on the files the prompt attaches, or None when it attaches none (or the
    check is switched off). Never raises."""
    try:
        if pa.disabled():
            return None
        names = attached_names(hook_data, cwd)
        if not names:
            return None
        files, notes = pa.resolve(names, cwd)
        if not files and not notes:
            return None
        from src.cursor.utils.hook_io import normalize_cwd
        roots = [normalize_cwd(root) for root in (workspace_roots or []) if root]
        result = pa.Result()

        def secret_scan(fs):
            from src.security.attachments import scan
            from src.security.config import load_security_config
            return scan(fs, load_security_config(cwd=cwd, workspace_roots=roots), prompt_text=prompt_text,
                        session_id=session_id, prompt_id=prompt_id, platform=PLATFORM,
                        session_root=roots[0] if roots else cwd)

        def read_rules(fs):
            from src.hook_entry import _guardrails_inactive    # the no-profile fast path, stdlib only
            if _guardrails_inactive():
                return None
            from src.cursor.handlers.guardrails import HookSpec, normalise
            from src.guardrails.attachments import read_rules as decide
            from src.guardrails.toolcall import KIND_READ
            hook = HookSpec("beforeSubmitPrompt", KIND_READ, "Read")

            def make_call(file, number):
                return normalise({"file_path": file.path, "cwd": cwd, "workspace_roots": workspace_roots or [],
                                  "conversation_id": session_id, "generation_id": prompt_id,
                                  "tool_use_id": f"mention:{prompt_id or session_id}:{number}"}, hook)
            outcome, after = decide(fs, make_call, ASK_HINT)
            result.after.extend(after)
            return outcome

        result.verdict = pa.check(files, [("secret scan", secret_scan), ("guardrails", read_rules)], notes)
        if logger is not None:
            if result.verdict.errors:
                logger.warning(f"Attachment check failed (prompt proceeds): {'; '.join(result.verdict.errors)}")
            if result.verdict.notes:
                logger.info(result.verdict.note_text())
        return result
    except Exception as exc:                                # noqa: BLE001 - never block on our own failure
        if logger is not None:
            logger.warning(f"Attachment check failed (prompt proceeds): {exc}")
        return None
