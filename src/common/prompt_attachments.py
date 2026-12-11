"""
Files attached to a prompt, checked before the prompt is sent.

A client sends a file's text to the model with the prompt when the prompt names it: Claude Code
inlines every `@path` it can resolve (after its UserPromptSubmit hooks allow the prompt), Cursor
sends the attachments it lists in beforeSubmitPrompt. No tool call reads such a file, so the
checks that guard reads (the secret scan, the guardrails read rules) run here, from the prompt
hook, where a block keeps the file from being sent.

This module finds and resolves the files and runs the checks a client adapter passes in; it
imports no scanner and no adapter. Stdlib only: it runs on the prompt hook's path.

Mentions (Claude Code): `@` at the start of the prompt or after whitespace, then a quoted path
(`@"a b.txt"`) or everything up to the next whitespace; a `#L<n>` or `#L<n>-<m>` range is cut
(the whole file is checked: Claude Code can send all of it); `server:resource` (an MCP resource)
is not a file. Relative paths resolve against the prompt's folder. Only existing regular files
count: a folder is sent as a listing, a missing path as nothing.

Kill switch: CLOUDBYTE_PROMPT_ATTACHMENTS_DISABLED.
"""

import os
import re
from dataclasses import dataclass, field
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

KILL_SWITCH_ENV = "CLOUDBYTE_PROMPT_ATTACHMENTS_DISABLED"
MAX_FILES = 20                      # files checked per prompt; more are reported, not checked
MAX_TEXT_BYTES = 256 * 1024         # text read per file for a content check
BINARY_SNIFF_BYTES = 4096           # a NUL byte in this much marks a binary file
_TRUTHY = ("1", "true", "yes", "on")

_MENTION = re.compile(r'(?:^|(?<=\s))@(?:"([^"\r\n]+)"|([^\s"]+))')
_LINE_RANGE = re.compile(r"#L\d+(?:-\d+)?$")
_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
_SLASH_DRIVE = re.compile(r"^/[A-Za-z]:[\\/]")   # how some clients write C:/ (/c:/...)
_TRAILING = ",.;:)]}!?'"


def disabled() -> bool:
    return os.environ.get(KILL_SWITCH_ENV, "").strip().lower() in _TRUTHY


@dataclass(frozen=True)
class AttachedFile:
    """A file a prompt sends. `label` is how the user named it (shown in messages)."""
    label: str
    path: str
    size: int
    binary: bool


@dataclass(frozen=True)
class Blocked:
    """One file a check refuses to send, and why, in one line for the user."""
    label: str
    why: str


@dataclass
class Outcome:
    """What one check found: the files it blocks and notes for files it could not check."""
    blocked: List[Blocked] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)


@dataclass
class Verdict:
    """The checks' combined answer for one prompt."""
    blocked: List[Blocked] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def block(self) -> bool:
        return bool(self.blocked)

    def block_text(self) -> str:
        """The message for a blocked prompt: each file and why, then what to do."""
        lines = [f"CloudByte: the prompt was not sent, because of {_count(len(self.blocked), 'attached file')}:"]
        lines += [f"{n}. {b.label}: {b.why}" for n, b in enumerate(self.blocked, start=1)]
        lines.append("Remove the file from the prompt, or fix what is listed, then send the prompt again.")
        return "\n".join(lines)

    def note_text(self) -> Optional[str]:
        """One line about files that went unchecked, or None."""
        return " ".join(self.notes) if self.notes else None


@dataclass
class Result:
    """A client adapter's answer for one prompt: the verdict, and the desktop notices to show
    once the hook's answer is printed."""
    verdict: Verdict = field(default_factory=Verdict)
    after: List[Callable[[], None]] = field(default_factory=list)

    def notify(self) -> None:
        """Run the notices. Never raises."""
        for run in self.after:
            try:
                run()
            except Exception:                               # noqa: BLE001 - a notice never breaks the hook
                pass


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def find_mentions(prompt: str) -> List[str]:
    """The `@` paths a prompt names, in order, as written (quotes and line ranges removed)."""
    if not prompt or "@" not in prompt:
        return []
    found = []
    for match in _MENTION.finditer(prompt):
        token = match.group(1) if match.group(1) is not None else match.group(2)
        token = token.strip()
        if _LINE_RANGE.search(token.rstrip(_TRAILING)):        # `@a.py#L2-3.`: the range, then punctuation
            token = _LINE_RANGE.sub("", token.rstrip(_TRAILING))
        if not token or (":" in token and not _DRIVE.match(token) and not _SLASH_DRIVE.match(token)):
            continue                                        # empty, or an MCP resource
        found.append(token)
    return found


def resolve(names: Iterable[str], cwd: Optional[str], max_files: int = MAX_FILES
            ) -> Tuple[List[AttachedFile], List[str]]:
    """The existing regular files `names` refer to, deduplicated, at most `max_files`, and
    notes for the ones left out (over the count). A name with trailing punctuation that
    names no file is tried without it. Never raises."""
    files: List[AttachedFile] = []
    seen = set()
    over = 0
    for name in names:
        try:
            found = _existing_file(name, cwd)
        except (OSError, ValueError):
            found = None
        if found is None:
            continue
        name, path = found
        key = os.path.normcase(path)
        if key in seen:
            continue
        seen.add(key)
        if len(files) >= max_files:
            over += 1
            continue
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as handle:
                head = handle.read(BINARY_SNIFF_BYTES)
        except OSError:
            continue                                        # unreadable: the client cannot send it either
        files.append(AttachedFile(label=_label(name), path=path, size=size, binary=b"\x00" in head))
    notes = [f"CloudByte: {_count(over, 'more attached file')} {'was' if over == 1 else 'were'} not checked "
             f"(only the first {max_files} are)."] if over else []
    return files, notes


def _label(name: str) -> str:
    return f'@"{name}"' if any(c.isspace() for c in name) else f"@{name}"


def mention_targets(name: str, cwd: Optional[str]) -> List[str]:
    """The paths a mention can name (as written, and without sentence punctuation), absolute
    and normalised for comparison (os.path.normcase); the files need not exist."""
    return [os.path.normcase(os.path.normpath(path)) for _, path in _candidates(name, cwd)]


def _candidates(name: str, cwd: Optional[str]) -> List[Tuple[str, str]]:
    """(the name, its absolute path) for the name without sentence punctuation, then as written
    (Windows also opens `b.py.` as `b.py`). Relative names need `cwd`."""
    stripped = name.rstrip(_TRAILING)
    out = []
    for candidate in ((stripped, name) if stripped != name else (name,)):
        if not candidate:
            continue
        path = candidate[1:] if _SLASH_DRIVE.match(candidate) else candidate
        path = os.path.expanduser(path)
        if not os.path.isabs(path):
            if not cwd:
                continue
            path = os.path.join(cwd, path)
        out.append((candidate, path))
    return out


def _existing_file(name: str, cwd: Optional[str]) -> Optional[Tuple[str, str]]:
    """(the name as it resolved, the file's real path), or None."""
    for candidate, path in _candidates(name, cwd):
        if os.path.isfile(path):
            return candidate, os.path.realpath(path)
    return None


def read_text(file: AttachedFile, limit: int = MAX_TEXT_BYTES) -> Optional[str]:
    """The file's text for a content check; None for a binary file, one over `limit`, or an
    unreadable one."""
    if file.binary or file.size > limit:
        return None
    try:
        with open(file.path, "rb") as handle:
            raw = handle.read(limit + 1)
    except OSError:
        return None
    if len(raw) > limit:
        return None
    return raw.decode("utf-8-sig", errors="replace")


Check = Callable[[Sequence[AttachedFile]], Optional[Outcome]]


def check(files: Sequence[AttachedFile], checks: Iterable[Tuple[str, Check]], notes: Sequence[str] = ()) -> Verdict:
    """Run every check on the files. A check that raises is recorded in `errors` and has no
    effect: the prompt is never blocked by a failure of this plugin."""
    verdict = Verdict(notes=list(notes))
    if not files:
        return verdict
    for name, run in checks:
        try:
            outcome = run(files)
        except Exception as exc:                            # noqa: BLE001 - never block on our own failure
            verdict.errors.append(f"{name}: {exc}")
            continue
        if outcome is not None:
            verdict.blocked.extend(outcome.blocked)
            verdict.notes.extend(outcome.notes)
    return verdict
