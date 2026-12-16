"""
What kind of input each Claude Code message is.

A session is not a list of typed prompts: it also holds slash commands, built-in
commands that never reach the model (/login, /clear), shell-mode input, compaction
summaries, messages typed while a turn runs, background-task reports and messages from
other sessions. Each gets a kind here, from two places:

  classify_hook_prompt(text)   the UserPromptSubmit text, at hook time (provisional, so
                               the row is right when it is first uploaded);
  classify_user_record(rec)    a transcript `user` record (authoritative: it carries
                               origin.kind, turnOrigin, promptSource, isCompactSummary).

Both are ordered rule lists. A new kind is one more function decorated with
@register_hook_rule or @register_record_rule; the first rule that answers wins.

Kinds that open a turn of their own (a USER_PROMPT row): OPENER_KINDS.
Kinds that join a running turn (a TURN_INPUT row): mid_turn_message, coordinator, and a
task_notification or peer_message delivered inside a running turn.
Kinds that are not turns (a SESSION_EVENT row or nothing): local_command, shell_input,
compaction_summary.
"""

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

TYPED_PROMPT = "typed_prompt"
QUEUED_PROMPT = "queued_prompt"
SLASH_COMMAND = "slash_command"
TASK_NOTIFICATION = "task_notification"
PEER_MESSAGE = "peer_message"
SCHEDULED = "scheduled"
MID_TURN_MESSAGE = "mid_turn_message"
COORDINATOR = "coordinator"
LOCAL_COMMAND = "local_command"
SHELL_INPUT = "shell_input"
COMPACTION_SUMMARY = "compaction_summary"

# Kinds a person produced. Everything else Claude Code produced itself.
HUMAN_OPENER_KINDS = frozenset({TYPED_PROMPT, QUEUED_PROMPT, SLASH_COMMAND})
# Kinds Claude Code starts a turn for by itself.
SYSTEM_OPENER_KINDS = frozenset({TASK_NOTIFICATION, PEER_MESSAGE, SCHEDULED})
OPENER_KINDS = HUMAN_OPENER_KINDS | SYSTEM_OPENER_KINDS

# Whether a turn Claude Code started by itself (a background report, a peer message, a
# scheduled wake-up) gets its own USER_PROMPT row, marked with its input_kind. Exact: the
# turn's tools, replies and guardrail events link to it. A server that counts every
# USER_PROMPT row as a typed prompt must filter on input_kind first. When False, such a
# turn gets no row and its tool calls are stored under the prompt that launched the work
# (a task notification names its launching tool call) or the session's latest prompt.
SYSTEM_TURN_ROWS = True

# Built-in commands that run without a model turn. A typed "/name" that is not in this
# list is a custom command or skill, which does start a model turn.
BUILTIN_LOCAL_COMMANDS = frozenset({
    "add-dir", "agents", "bashes", "bug", "clear", "color", "compact", "config", "context",
    "cost", "doctor", "exit", "export", "feedback", "help", "hooks", "ide", "keybindings",
    "login", "logout", "mcp", "memory", "model", "effort", "output-style", "permissions",
    "plugin", "plugins", "privacy-settings", "quit", "release-notes", "resume", "rewind",
    "sandbox", "skills", "stats", "status", "terminal-setup", "theme", "todos",
    "upgrade", "usage", "vim", "fast", "rename", "tasks", "workflows", "remote-control",
})

INTERRUPT_PREFIX = "[Request interrupted by user"

PEER_PREFIX = "Another Claude session sent a message"

_WRAPPER_PATTERNS = (
    (r"<ide[^>]*>[\s\S]*?</ide[^>]*>", 0),
    (r"<ide[^>]*>[\s\S]*?(?=<\w|$)", 0),
    (r"<system-reminder>.*?</system-reminder>\s*", re.DOTALL),
    (r"<user-prompt-submit-hook.*?</user-prompt-submit-hook>\s*", re.DOTALL),
    (r"<sessionstart-hook-additional-context.*?</sessionstart-hook-additional-context>\s*", re.DOTALL),
    (r"<sessionstart-hook.*?</sessionstart-hook>\s*", re.DOTALL),
)
_WRAPPERS = [re.compile(p, f) for p, f in _WRAPPER_PATTERNS]
_OPEN_TAG = re.compile(r"<([a-zA-Z][\w-]*)>")
_SLASH = re.compile(r"^/(?P<name>[A-Za-z0-9][\w:.-]*)(?:\s+(?P<args>[\s\S]*))?$")

# The blocks Claude Code writes its own messages with. A message is one of these kinds only
# when it is nothing but such blocks: a person who pastes a tag into a prompt also writes
# other text, so that prompt stays a typed prompt.
_TASK_NOTIFICATION_BLOCK = re.compile(r"<task-notification>[\s\S]*?</task-notification>")
_AGENT_MESSAGE_BLOCK = re.compile(r"<agent-message\b[^>]*>[\s\S]*?</agent-message>")
_SHELL_INPUT_BLOCK = re.compile(r"<bash-input>[\s\S]*?</bash-input>")
_COMMAND_BLOCK = re.compile(r"<(command-[\w-]+)>[\s\S]*?</\1>")
_LOCAL_OUTPUT_BLOCK = re.compile(
    r"<(local-command-stdout|local-command-stderr|local-command-caveat|bash-stdout|bash-stderr)>[\s\S]*?</\1>")


def _only(text: str, block: "re.Pattern[str]") -> bool:
    """Whether text is one or more of these blocks and nothing else (whitespace aside)."""
    rest, found = block.subn("", text or "")
    return found > 0 and not rest.strip()


def is_local_output(text: str) -> bool:
    """Whether text is a built-in command's or a shell-mode command's output: output blocks
    (with the command's own tags at most) and nothing else."""
    rest, found = _LOCAL_OUTPUT_BLOCK.subn("", clean_prompt_text(text))
    return found > 0 and not _COMMAND_BLOCK.sub("", rest).strip()


def _is_peer_text(text: str) -> bool:
    """A message from another session: Claude Code's peer preamble or tag, with the message
    block itself."""
    starts = text.startswith(PEER_PREFIX) or text.lstrip().startswith("<agent-message")
    return starts and _AGENT_MESSAGE_BLOCK.search(text) is not None


@dataclass(frozen=True)
class Classified:
    """One input's kind and what to store for it."""
    kind: str
    text: str = ""                       # what the prompt or input row stores
    command_name: Optional[str] = None   # for slash and local commands, without the slash
    launch_tool_use_id: Optional[str] = None   # a task notification's launching tool call
    task_id: Optional[str] = None        # a task notification's task (often the agent id)

    @property
    def opens_turn(self) -> bool:
        return self.kind in OPENER_KINDS


def clean_prompt_text(text: Optional[str]) -> str:
    """The prompt without the context wrappers Claude Code adds (IDE selection, system
    reminders, hook context). Task notifications and command tags are kept: they are
    classified, not stripped."""
    if not text:
        return ""
    for pattern in _WRAPPERS:
        text = pattern.sub("", text)
    return text.strip()


def tags(text: str) -> Dict[str, str]:
    """The first value of each simple <tag>value</tag> pair in text, nested ones included
    (<task-notification> wraps <tool-use-id>, <summary> and others)."""
    text = text or ""
    out: Dict[str, str] = {}
    for m in _OPEN_TAG.finditer(text):
        name = m.group(1)
        if name in out:
            continue
        end = text.find(f"</{name}>", m.end())
        if end != -1:
            out[name] = text[m.end():end].strip()
    return out


def record_text(record: Dict[str, Any]) -> str:
    """The plain text of a transcript user record (string content or text items)."""
    message = record.get("message")
    return content_text(message.get("content") if isinstance(message, dict) else None)


def content_text(content: Any) -> str:
    """The plain text of a message content value: a string, or a list of text items (and
    bare strings) joined by a blank line. '' for anything else."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, str) and item.strip():
                parts.append(item)
            elif isinstance(item, dict) and item.get("type") == "text" and item.get("text"):
                parts.append(item["text"])
        return "\n\n".join(parts)
    return ""


def is_tool_result(record: Dict[str, Any]) -> bool:
    message = record.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    return isinstance(content, list) and any(
        isinstance(item, dict) and item.get("type") == "tool_result" for item in content)


def interrupt_reason(text: str) -> Optional[str]:
    """For Claude Code's interrupt marker ("[Request interrupted by user]", "... for tool
    use]"): 'tool_use' when a tool call was cut off, else 'request'. None for any other text."""
    stripped = (text or "").strip()
    if not stripped.startswith(INTERRUPT_PREFIX):
        return None
    return "tool_use" if "tool use" in stripped[len(INTERRUPT_PREFIX):] else "request"


def command_kind(name: str) -> str:
    return LOCAL_COMMAND if name.lower() in BUILTIN_LOCAL_COMMANDS else SLASH_COMMAND


def _task_notification(text: str) -> Classified:
    values = tags(text)
    summary = values.get("summary") or values.get("status") or ""
    shown = f"Task notification: {summary}" if summary else "Task notification"
    return Classified(TASK_NOTIFICATION, shown, launch_tool_use_id=values.get("tool-use-id") or None,
                      task_id=values.get("task-id") or None)


def _peer_text(text: str) -> str:
    """The message without Claude Code's peer preamble and tags. Its line breaks are kept: a
    message can be markdown (a subagent's report handed back), and its lists, headings and code
    need them. Spaces at line ends and runs of blank lines are dropped. The id of the row does
    not change with this: text_hash() normalises whitespace."""
    body = text.split(":", 1)[1] if text.startswith(PEER_PREFIX) and ":" in text else text
    body = re.sub(r"<[^>]+>", " ", body)
    lines = [line.rstrip() for line in body.splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


# -- hook-time rules (UserPromptSubmit text) ---------------------------------------------

HookRule = Callable[[str], Optional[Classified]]
_HOOK_RULES: List[Tuple[int, HookRule]] = []


def register_hook_rule(order: int) -> Callable[[HookRule], HookRule]:
    """Add a UserPromptSubmit rule. Lower order runs first; the first answer wins."""
    def wrap(fn: HookRule) -> HookRule:
        _HOOK_RULES.append((order, fn))
        _HOOK_RULES.sort(key=lambda item: item[0])
        return fn
    return wrap


@register_hook_rule(10)
def _hook_task_notification(text: str) -> Optional[Classified]:
    return _task_notification(text) if _only(text, _TASK_NOTIFICATION_BLOCK) else None


@register_hook_rule(20)
def _hook_peer(text: str) -> Optional[Classified]:
    return Classified(PEER_MESSAGE, _peer_text(text)) if _is_peer_text(text) else None


@register_hook_rule(30)
def _hook_shell_input(text: str) -> Optional[Classified]:
    return Classified(SHELL_INPUT, "") if _only(text, _SHELL_INPUT_BLOCK) else None


@register_hook_rule(40)
def _hook_command_tag(text: str) -> Optional[Classified]:
    if not _only(text, _COMMAND_BLOCK):
        return None
    values = tags(text)
    name = (values.get("command-name") or "").lstrip("/")
    if not name:
        return None
    args = values.get("command-args") or ""
    return Classified(command_kind(name), f"/{name} {args}".strip(), command_name=name)


@register_hook_rule(50)
def _hook_slash(text: str) -> Optional[Classified]:
    m = _SLASH.match(text.strip())
    if not m:
        return None
    name = m.group("name")
    return Classified(command_kind(name), text.strip(), command_name=name)


def classify_hook_prompt(text: Optional[str]) -> Classified:
    """The kind of a UserPromptSubmit prompt from its text alone. Whether it joins a
    running turn (same prompt_id as an existing turn) is the caller's check."""
    cleaned = clean_prompt_text(text)
    for _, rule in _HOOK_RULES:
        found = rule(cleaned)
        if found is not None:
            return found
    return Classified(TYPED_PROMPT, cleaned)


# -- transcript rules (user records) -----------------------------------------------------

RecordRule = Callable[[Dict[str, Any], str], Optional[Classified]]
_RECORD_RULES: List[Tuple[int, RecordRule]] = []
_NOT_INPUT = Classified("", "")   # a rule's answer for "not an input at all"


def register_record_rule(order: int) -> Callable[[RecordRule], RecordRule]:
    """Add a transcript user-record rule. Lower order runs first; the first answer wins.
    A rule returns a Classified, _NOT_INPUT for a record that is no input, or None to
    pass."""
    def wrap(fn: RecordRule) -> RecordRule:
        _RECORD_RULES.append((order, fn))
        _RECORD_RULES.sort(key=lambda item: item[0])
        return fn
    return wrap


@register_record_rule(10)
def _rec_tool_result(rec: Dict[str, Any], text: str) -> Optional[Classified]:
    return _NOT_INPUT if is_tool_result(rec) else None


@register_record_rule(20)
def _rec_interrupt(rec: Dict[str, Any], text: str) -> Optional[Classified]:
    return _NOT_INPUT if interrupt_reason(text) else None


@register_record_rule(30)
def _rec_compact_summary(rec: Dict[str, Any], text: str) -> Optional[Classified]:
    return Classified(COMPACTION_SUMMARY, "") if rec.get("isCompactSummary") else None


def _origin_kind(rec: Dict[str, Any]) -> str:
    origin = rec.get("origin")
    return origin.get("kind", "") if isinstance(origin, dict) else ""


@register_record_rule(40)
def _rec_peer(rec: Dict[str, Any], text: str) -> Optional[Classified]:
    if _origin_kind(rec) == "peer" or rec.get("turnOrigin") == "peer" or _is_peer_text(text):
        origin = rec.get("origin") if isinstance(rec.get("origin"), dict) else {}
        body = origin.get("body") if isinstance(origin.get("body"), str) else None
        return Classified(PEER_MESSAGE, _peer_text(body or text))
    return None


@register_record_rule(50)
def _rec_task_notification(rec: Dict[str, Any], text: str) -> Optional[Classified]:
    if _origin_kind(rec) == "task-notification" or rec.get("turnOrigin") == "task_notification" \
            or _only(clean_prompt_text(text), _TASK_NOTIFICATION_BLOCK):
        return _task_notification(text)
    return None


@register_record_rule(60)
def _rec_coordinator(rec: Dict[str, Any], text: str) -> Optional[Classified]:
    return Classified(COORDINATOR, clean_prompt_text(text)) if _origin_kind(rec) == "coordinator" else None


@register_record_rule(65)
def _rec_scheduled(rec: Dict[str, Any], text: str) -> Optional[Classified]:
    # A scheduled wake-up or reminder: Claude Code writes it as a meta record.
    if rec.get("turnOrigin") == "scheduled" or rec.get("wakeupSource"):
        return Classified(SCHEDULED, clean_prompt_text(text) or "Scheduled turn")
    return None


@register_record_rule(70)
def _rec_meta(rec: Dict[str, Any], text: str) -> Optional[Classified]:
    # Skill bodies, system reminders, caveats: text Claude Code adds, never an input.
    return _NOT_INPUT if rec.get("isMeta") else None


@register_record_rule(80)
def _rec_local_output(rec: Dict[str, Any], text: str) -> Optional[Classified]:
    return _NOT_INPUT if is_local_output(text) else None


@register_record_rule(90)
def _rec_shell_input(rec: Dict[str, Any], text: str) -> Optional[Classified]:
    return Classified(SHELL_INPUT, "") if _only(clean_prompt_text(text), _SHELL_INPUT_BLOCK) else None


@register_record_rule(100)
def _rec_command(rec: Dict[str, Any], text: str) -> Optional[Classified]:
    if not _only(clean_prompt_text(text), _COMMAND_BLOCK):
        return None
    values = tags(text)
    name = (values.get("command-name") or "").lstrip("/")
    if not name:
        return None
    args = values.get("command-args") or ""
    return Classified(command_kind(name), f"/{name} {args}".strip(), command_name=name)


@register_record_rule(110)
def _rec_queued(rec: Dict[str, Any], text: str) -> Optional[Classified]:
    cleaned = clean_prompt_text(text)
    if not cleaned:
        return None
    if rec.get("promptSource") == "queued":
        return Classified(QUEUED_PROMPT, cleaned)
    return None


def classify_user_record(record: Dict[str, Any]) -> Optional[Classified]:
    """The kind of a transcript user record, or None when it is no input (a tool result,
    an interrupt marker, a skill body, a wrapper with nothing typed)."""
    if record.get("type") != "user":
        return None
    text = record_text(record)
    for _, rule in _RECORD_RULES:
        found = rule(record, text)
        if found is _NOT_INPUT:
            return None
        if found is not None:
            return found
    cleaned = clean_prompt_text(text) or attachment_label(record)
    if not cleaned:
        return None
    return Classified(TYPED_PROMPT, cleaned)


def attachment_label(record: Dict[str, Any]) -> str:
    """'[image]', '[2 images]', '[document]' for a user record whose content is only
    attachments, so a prompt sent with no text still gets its row. '' otherwise."""
    message = record.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, list):
        return ""
    counts: Dict[str, int] = {}
    for item in content:
        if isinstance(item, dict) and item.get("type") in ("image", "document"):
            counts[item["type"]] = counts.get(item["type"], 0) + 1
    parts = [f"[{n} {kind}s]" if n > 1 else f"[{kind}]" for kind, n in sorted(counts.items())]
    return " ".join(parts)


def classify_queued_command(attachment: Dict[str, Any]) -> Classified:
    """The kind of an input Claude Code delivered inside a running turn (a
    `queued_command` attachment)."""
    mode = attachment.get("commandMode") or ""
    origin = attachment.get("origin") if isinstance(attachment.get("origin"), dict) else {}
    kind_of_origin = origin.get("kind", "")
    text = content_text(attachment.get("prompt"))     # a string, or a list of text items
    if mode == "task-notification" or kind_of_origin == "task-notification" \
            or _only(clean_prompt_text(text), _TASK_NOTIFICATION_BLOCK):
        return _task_notification(text)
    if kind_of_origin == "peer":
        body = origin.get("body") if isinstance(origin.get("body"), str) else None
        return Classified(PEER_MESSAGE, _peer_text(body or text))
    if kind_of_origin == "coordinator":
        return Classified(COORDINATOR, clean_prompt_text(text))
    return Classified(MID_TURN_MESSAGE, clean_prompt_text(text))


_AI_AGENT_VERSION = re.compile(r"claude-code_(\d+)-(\d+)-(\d+)")


def client_version_from_env(environ: Dict[str, str]) -> Optional[str]:
    """Claude Code's version from the hook environment (AI_AGENT=claude-code_2-1-335_...)."""
    m = _AI_AGENT_VERSION.search(environ.get("AI_AGENT", "") or "")
    return ".".join(m.groups()) if m else None
