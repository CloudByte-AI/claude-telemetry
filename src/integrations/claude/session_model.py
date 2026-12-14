"""
The structured view of a Claude Code session that the transcript parser builds and
the ingest step stores.

Every object is keyed by Claude Code's own id, so the same object read twice (a
second Stop, the recovery pass, SessionEnd) maps to the same row:

  Turn            jsonl_prompt_id (Claude's prompt id)
  AssistantMsg    message_id (one model request; request_id is 1:1)
  ToolCall        tool_use_id
  Agent           agent_id; AgentRun = (agent_id, jsonl_prompt_id)
  TurnInput       input_id (derived from the turn, the kind and the text)
  SessionEvent    the transcript record's uuid
  HookRun         the transcript record's uuid (and index)
  costs           the start time of the Claude Code process that wrote the cost record

No database code here.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Turn outcomes, strongest first when two sources disagree.
OUTCOME_PRIORITY = {"interrupted": 3, "api_error": 2, "completed": 1, "unknown": 0}


def _count(value: Any) -> int:
    """A token count: a number (not a flag), else 0."""
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0


@dataclass
class AssistantMsg:
    """One assistant message = one model request (its records merged)."""
    message_id: str
    agent_id: Optional[str]
    order: int                       # position of its first record in the read
    uuid: Optional[str] = None
    parent_uuid: Optional[str] = None
    jsonl_prompt_id: Optional[str] = None
    request_id: Optional[str] = None
    request_ref: Optional[str] = None
    model: str = ""
    requested_model: Optional[str] = None
    effort: Optional[str] = None
    query_source: Optional[str] = None
    stop_reason: Optional[str] = None
    text: str = ""
    thinking_texts: List[str] = field(default_factory=list)
    has_thinking: bool = False
    thinking_duration_ms: Optional[int] = None
    tool_use_ids: List[str] = field(default_factory=list)
    usage: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = ""              # first record
    is_synthetic: bool = False
    is_api_error: bool = False
    role: Optional[str] = None       # narration | final | synthetic | api_error (text messages)
    seq: Optional[int] = None

    def tokens(self) -> Dict[str, int]:
        """The message's usage in the plugin's column names (0 when absent)."""
        u = self.usage if isinstance(self.usage, dict) else {}
        creation = u.get("cache_creation") if isinstance(u.get("cache_creation"), dict) else {}
        return {
            "input_tokens": _count(u.get("input_tokens")),
            "output_tokens": _count(u.get("output_tokens")),
            "cache_read_tokens": _count(u.get("cache_read_input_tokens")),
            "cache_creation_tokens": _count(u.get("cache_creation_input_tokens")),
            "cache_creation_5m_tokens": _count(creation.get("ephemeral_5m_input_tokens")),
            "cache_creation_1h_tokens": _count(creation.get("ephemeral_1h_input_tokens")),
        }

    def reasoning_tokens(self) -> Optional[int]:
        """The part of output_tokens the model spent thinking (usage.output_tokens_details.
        thinking_tokens), or None when the usage does not report it. Already counted in
        output_tokens: a breakdown, never added to a total."""
        u = self.usage if isinstance(self.usage, dict) else {}
        details = u.get("output_tokens_details")
        value = details.get("thinking_tokens") if isinstance(details, dict) else None
        return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None

    @property
    def counts_usage(self) -> bool:
        """A real model request (synthetic messages cost nothing and have no request)."""
        return not self.is_synthetic and bool(self.usage)


@dataclass
class ToolCall:
    tool_use_id: str
    name: str
    message_id: str
    agent_id: Optional[str]
    input: Any = None
    uuid: Optional[str] = None
    parent_uuid: Optional[str] = None
    model: str = ""
    jsonl_prompt_id: Optional[str] = None
    first_in_message: bool = False   # carries its message's usage on the legacy token table
    started_at: Optional[str] = None
    ended_at: Optional[str] = None
    duration_ms: Optional[int] = None
    has_result: bool = False
    result_text: str = ""
    is_error: bool = False
    status: Optional[str] = None     # completed | error | denied | interrupted
    denial_kind: Optional[str] = None
    result_meta: Any = None          # toolUseResult (the Agent tool's carries the agent id)


@dataclass
class TurnInput:
    input_id: str
    jsonl_prompt_id: Optional[str]
    kind: str
    text: str
    text_hash: str
    delivery_id: Optional[str]
    timestamp: Optional[str]


@dataclass
class Turn:
    """One turn: everything under one Claude prompt id in the main conversation."""
    jsonl_prompt_id: str
    order: int
    opener: Optional[Dict[str, Any]] = None      # the user record that opened it
    kind: Optional[str] = None
    text: str = ""
    command_name: Optional[str] = None
    launch_tool_use_id: Optional[str] = None
    task_id: Optional[str] = None
    timestamp: Optional[str] = None
    messages: List[AssistantMsg] = field(default_factory=list)   # main thread, in order
    interrupt_reason: Optional[str] = None       # tool_use | request
    api_error: bool = False
    compacted: bool = False
    has_local_output: bool = False
    closed: bool = False                          # nothing more will be added to it
    blocked: bool = False                         # a hook blocked the prompt: it never ran
    later_opener_seen: bool = False
    final_pending: bool = False                   # ended, but its final reply is not in the file yet
    # What the prompt attached (USER_PROMPT.attachments): {"type": "file" | "directory",
    # "file_path"} for its `@` mentions, {"type": "image" | "document", "media_type"} for
    # pasted ones. Never content.
    attachments: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def final(self) -> Optional[AssistantMsg]:
        for msg in reversed(self.messages):
            if msg.role == "final":
                return msg
        return None

    def outcome(self) -> Optional[str]:
        if self.interrupt_reason:
            return "interrupted"
        if self.api_error:
            return "api_error"
        if self.closed:
            return "completed"
        return None


@dataclass
class AgentRun:
    agent_id: str
    jsonl_prompt_id: str
    order: int
    started_at: Optional[str] = None
    ended_at: Optional[str] = None
    message_ids: List[str] = field(default_factory=list)
    tool_use_ids: List[str] = field(default_factory=list)
    final_text: str = ""
    status: Optional[str] = None


@dataclass
class Agent:
    agent_id: str
    meta: Dict[str, Any] = field(default_factory=dict)
    workflow_id: Optional[str] = None
    parent_tool_use_id: Optional[str] = None
    link_method: Optional[str] = None
    reported: Dict[str, Any] = field(default_factory=dict)   # the Agent tool result
    runs: Dict[str, AgentRun] = field(default_factory=dict)  # by jsonl_prompt_id
    model: Optional[str] = None


@dataclass
class SessionEvent:
    event_id: str
    event_type: str
    name: Optional[str] = None
    jsonl_prompt_id: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: Optional[str] = None


@dataclass
class HookRun:
    run_id: str
    hook_event: Optional[str]
    hook_command: str
    outcome: str
    duration_ms: Optional[int]
    timestamp: Optional[str]


@dataclass
class BlockedPrompt:
    """A prompt a UserPromptSubmit hook blocked, as Claude Code's notice quotes it. Claude Code
    writes no record of the prompt itself, so this is the only trace of it in the transcript."""
    text: str
    running_pid: Optional[str]      # the main turn current then (a message sent mid-turn joins it)
    timestamp: str


@dataclass
class SessionModel:
    """What one read of a transcript (and its subagent files) contains."""
    turns: Dict[str, Turn] = field(default_factory=dict)
    messages: Dict[str, AssistantMsg] = field(default_factory=dict)
    tools: Dict[str, ToolCall] = field(default_factory=dict)
    agents: Dict[str, Agent] = field(default_factory=dict)
    inputs: Dict[str, TurnInput] = field(default_factory=dict)
    events: Dict[str, SessionEvent] = field(default_factory=dict)
    hook_runs: Dict[str, HookRun] = field(default_factory=dict)
    # Claude Code's own cost record, per process that wrote it: {process start: facts}
    costs: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    ai_title: Optional[str] = None
    custom_title: Optional[str] = None
    entrypoint: Optional[str] = None
    client_version: Optional[str] = None
    record_types: Dict[str, set] = field(default_factory=dict)   # type -> field names (drift)
    # Records this read could not use (a shape this parser does not know): skipped one by
    # one, so the rest of the session is still stored. {field: how many records}.
    skipped_records: int = 0
    unexpected_fields: Dict[str, int] = field(default_factory=dict)
    blocked: List[BlockedPrompt] = field(default_factory=list)

    def turns_in_order(self) -> List[Turn]:
        return sorted(self.turns.values(), key=lambda t: t.order)
