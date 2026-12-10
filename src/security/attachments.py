"""
The secret scan for files a prompt attaches (src/common/prompt_attachments.py).

A secret in an attached file blocks the prompt, as a secret typed into it does: the file's text
would reach the model with the prompt. The same profiles, detectors and allowlist as the
prompt scan apply, except the raw entropy fallback (high-entropy base64 and hex strings): in
ordinary files (fixtures, lock files, captured payloads) it flags hashes and ids, which would
block prompts for many files that hold no secret; the specific detectors and key-named values
(`SECRET=...`) still apply.

Binary files are not scanned (there is no text to scan); files over the read limit are not
scanned and are reported in a note. One SECURITY_SCAN_EVENT row records a block: target
`prompt` (the file is part of what the prompt sends), each finding marked with its file, and
as masked text the prompt plus only the masked lines that hold a finding, never a whole file
and never a raw value.
"""

import hashlib
import time
from typing import List, Optional, Sequence

from src.common.prompt_attachments import MAX_TEXT_BYTES, AttachedFile, Blocked, Outcome, read_text

# The entropy fallback's raw-string findings, left out for attached files.
RAW_ENTROPY_TYPES = frozenset({"High-Entropy Base64 String", "High-Entropy Hex String"})
MAX_MASKED_LINE = 300               # characters of a masked line kept in the event


def scan(files: Sequence[AttachedFile], config, *, prompt_text: str, session_id: Optional[str],
         prompt_id: Optional[str], platform: str, session_root: Optional[str]) -> Optional[Outcome]:
    """Scan the files with the prompt's scan config. None when scanning is off; else the files
    to block (each with what was found and where) and a note for files too large to scan."""
    if not getattr(config, "enabled", False) or not getattr(config, "scan_attachments", True):
        return None
    from src.security.detectors.base import ScanResult
    from src.security.masker import mask_text
    from src.security.scanner import scan_text

    outcome = Outcome()
    kept_all: List = []
    masked_lines: List[str] = []
    too_large = 0
    line_count = 0
    started = time.perf_counter()
    for file in files:
        if file.binary:
            continue
        if file.size > MAX_TEXT_BYTES:
            too_large += 1
            continue
        text = read_text(file)
        if text is None:
            continue
        result = scan_text(text, config.prompt_config)
        line_count += result.line_count
        kept = [f for f in result.findings if f.type not in RAW_ENTROPY_TYPES]
        if not kept:
            continue
        for finding in kept:
            finding.attachment = file.label
            if finding.line_number is None:                 # keyword findings carry no position
                start = finding.char_start
                if start is None and finding.secret_value:
                    start = text.lower().find(str(finding.secret_value).lower())
                if start is not None and start >= 0:
                    finding.line_number = text.count("\n", 0, start) + 1
        kept_all.extend(kept)
        outcome.blocked.append(Blocked(file.label, _what(kept)))
        masked_lines.extend(_masked_lines(file.label, text, kept, mask_text))
    if too_large:
        outcome.notes.append(f"CloudByte: {_files(too_large)} not scanned for secrets "
                             f"(over {MAX_TEXT_BYTES // 1024} KB).")
    if kept_all:
        from src.security.db_writer import write_finding
        event = ScanResult(findings=kept_all,
                           prompt_hash=hashlib.sha256((prompt_text or "").encode("utf-8", "replace")).hexdigest(),
                           scan_ms=round((time.perf_counter() - started) * 1000, 2),
                           scan_strategy="attachments", line_count=line_count)
        masked = (prompt_text or "").rstrip() + "\n\n" + "\n".join(masked_lines)
        event.masked_text = masked
        write_finding(session_id=session_id, scan_target="prompt", result=event, blocked=True,
                      masked_text=masked, platform=platform, prompt_id=prompt_id, config=config,
                      session_root=session_root)
    return outcome


def _files(n: int) -> str:
    return "1 attached file was" if n == 1 else f"{n} attached files were"


def _what(findings) -> str:
    """`contains a GitHub Personal Access Token (line 2)`, at most three, then how many more."""
    parts = [f"{f.type} (line {f.line_number})" if f.line_number else f.type for f in findings[:3]]
    more = len(findings) - len(parts)
    text = ", ".join(parts) + (f", and {more} more" if more else "")
    return f"contains {text}"


def _masked_lines(label: str, text: str, findings, mask_text) -> List[str]:
    """Each line that holds a finding, masked, as `@file line N: ...`."""
    lines = text.splitlines()
    by_line = {}
    for finding in findings:
        if finding.line_number:
            by_line.setdefault(finding.line_number, []).append(finding)
    out = []
    for number in sorted(by_line):
        if 1 <= number <= len(lines):
            masked = mask_text(lines[number - 1], by_line[number])
            # A value spanning several lines (a key block) does not match one line: mask any
            # piece of it the line still holds.
            for finding in findings:
                for piece in (finding.secret_value or "").splitlines():
                    if len(piece.strip()) >= 8 and piece.strip() in masked:
                        masked = masked.replace(piece.strip(), finding.masked_value)
            out.append(f"{label} line {number}: {masked[:MAX_MASKED_LINE]}")
    return out
