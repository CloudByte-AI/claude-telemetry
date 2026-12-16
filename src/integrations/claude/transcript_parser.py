"""
Claude Code transcript records -> SessionModel (src/integrations/claude/session_model.py).

Input: the records of one read (transcript_window.read_window): the main transcript's
lines, then each subagent file's lines. Subagent records carry `agentId` (and the
window adds `_agent_id` / `_workflow_id` from the file path, for versions that do not).

Linking rules (all exact ids; the order of records is only a fallback):
  - a user record's `promptId` names its turn (prompt, tool results, interrupt markers);
  - an assistant record has no promptId: its turn is the first record up its
    `parentUuid` chain that has one, else the turn current at that point of the file;
  - an agent's assistant record: Claude Code stamps an agent's records with the turn that
    is current when each is written, and a background agent goes on working while new
    turns start, so its chain can name the turn before the one it was made in. Its turn is
    the latest main-conversation turn first stamped (on any record of the read) at or
    before its own time, never one before its chain's turn;
  - an assistant message is its `message.id`; its records are merged, its usage is the
    last record's (every record of a split response carries the same final usage since
    2.1.306; earlier versions put partial usage on early records);
  - a tool call is its `tool_use_id`; its result is the tool_result with that id; it
    belongs to the turn of the request that made it (its result's stamp only when that
    request has no turn), so a request's usage and its calls always share one turn;
  - an agent is its `agentId`; a run of it is the turn (promptId) its records carry;
  - an agent's parent call is the Agent tool result naming it, else its meta file's
    `toolUseId`, else its workflow.

Tolerant by design: unknown record types and fields are ignored (their names are kept
for drift detection), and a missing field degrades one value, never the read.
"""

import bisect
import hashlib
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from src.integrations.claude import message_kinds as kinds
from src.integrations.claude.session_model import (
    Agent, AgentRun, AssistantMsg, BlockedPrompt, HookRun, SessionEvent, SessionModel, ToolCall, Turn,
    TurnInput,
)

AGENT_TOOL_NAMES = frozenset({"Agent", "Task"})
# The tool a subagent can end with to hand its report back ({"message": report}).
HAND_BACK_TOOL = "SubagentHandback"

# The type of each record field this parser reads, as Claude Code writes it (versions 2.1.145
# to 2.1.337 use exactly these types). A value of another type is treated as missing
# (_Builder.checked), so a format change degrades one value instead of failing the read.
# NUMBER is an int or a float, never a bool.
NUMBER = (int, float)
_RECORD_FIELDS: Dict[str, Tuple[type, ...]] = {
    **{name: (str,) for name in (
        "type", "uuid", "parentUuid", "promptId", "timestamp", "sessionId", "version", "entrypoint",
        "subtype", "agentId", "_agent_id", "_workflow_id", "requestId", "requestRef", "requestedModel",
        "promptSource", "turnOrigin", "toolDenialKind", "id", "aiTitle", "customTitle", "wakeupSource",
        "effort", "content")},
    **{name: (bool,) for name in (
        "isSidechain", "isMeta", "isCompactSummary", "isApiErrorMessage", "hasUnknownModelCost")},
    **{name: (dict,) for name in (
        "message", "attachment", "origin", "compactMetadata", "modelUsage", "promptSubmitEnding", "commandRun")},
    **{name: NUMBER for name in (
        "startTime", "thinkingDurationMs", "totalCostUSD", "totalDuration", "totalAPIDuration",
        "totalAPIDurationWithoutRetries", "totalToolDuration", "totalLinesAdded", "totalLinesRemoved",
        "retryAttempt", "maxRetries")},
    "hookInfos": (list,),
    "toolUseResult": (dict, list, str),
    "error": (dict, str),
}
_MESSAGE_FIELDS: Dict[str, Tuple[type, ...]] = {
    "id": (str,), "model": (str,), "role": (str,), "stop_reason": (str,), "usage": (dict,), "content": (str, list),
}


_ORIGINAL_PROMPT = "\n\nOriginal prompt: "
# A turn opened by a blocked prompt's text counts as that prompt only this close before the notice.
_BLOCKED_OPENER_SECONDS = 60


def _quoted_prompt(content: Any) -> Optional[str]:
    """The prompt a UserPromptSubmit hook blocked, as Claude Code's notice quotes it
    ("UserPromptSubmit operation blocked by hook:\\n<reason>\\n\\nOriginal prompt: <prompt>").
    None when the notice quotes none."""
    if not isinstance(content, str) or _ORIGINAL_PROMPT not in content:
        return None
    return content.split(_ORIGINAL_PROMPT, 1)[1]


def _fits(value: Any, allowed: Tuple[type, ...]) -> bool:
    if isinstance(value, bool):
        return bool in allowed
    return isinstance(value, allowed)
# A turn is over when its last main-thread message stops for one of these reasons.
_ENDING_STOP_REASONS = frozenset({"end_turn", "stop_sequence", "max_tokens", "refusal",
                                  "model_context_window_exceeded"})
_DENIED_TEXT = "The user doesn't want to proceed with this tool use"
_HOOK_COMMAND = re.compile(r"-m\s+(src\.(?:main|hook_entry|cursor\.main))((?:\s+[a-z_]+){0,2})")
# A hook registered with a `statusMessage` is recorded with that message in place of its command
# (measured, Claude Code 2.1.335). This plugin's status messages -> the command they stand for;
# kept equal to the hooks files by a contract test.
HOOK_STATUS_MESSAGES = {"CloudByte: checking guardrails...": "src.hook_entry claude"}
# Attachment records Claude Code adds for a prompt's `@` mentions -> the type stored.
_MENTION_ATTACHMENTS = {"file": "file", "already_read_file": "file", "directory": "directory"}
_MAX_ATTACHMENT_CHAIN = 500        # attachment records walked from one prompt line

_HOOK_OUTCOMES = {
    "hook_success": "success",
    "hook_non_blocking_error": "error",
    "hook_error_during_execution": "error",
    "hook_blocking_error": "blocking",
    "hook_cancelled": "cancelled",
}
_MAX_CHAIN = 200


def text_hash(text: str) -> str:
    """Hash of a text with its whitespace normalised (the same message from two sources)."""
    return hashlib.sha256(re.sub(r"\s+", " ", (text or "").strip()).encode("utf-8")).hexdigest()


def turn_input_id(session_id: str, jsonl_prompt_id: Optional[str], kind: str, text: str) -> str:
    """The id of a TURN_INPUT row. The hook and the transcript compute the same id for the
    same message, so its two sightings land on one row."""
    raw = f"{session_id}|{jsonl_prompt_id or ''}|{kind}|{text_hash(text)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def hook_command_tag(command: str) -> Optional[str]:
    """'src.main stop' for one of this plugin's hook commands, or for the status message such a
    hook is recorded with; else None (never a path)."""
    status = HOOK_STATUS_MESSAGES.get((command or "").strip())
    if status:
        return status
    m = _HOOK_COMMAND.search(command or "")
    if not m:
        return None
    return (m.group(1) + m.group(2)).strip()


def _int(value: Any) -> Optional[int]:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _parse_ms(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    from datetime import datetime
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp() * 1000.0
    except ValueError:
        return None


def _result_text(item: Dict[str, Any]) -> str:
    raw = item.get("content", "")
    if isinstance(raw, list):
        return " ".join(x.get("text", "") for x in raw if isinstance(x, dict)).strip()
    return str(raw or "").strip()


class _Builder:
    def __init__(self, session_id: str, agent_meta: Dict[str, Dict[str, Any]],
                 ended_prompt_ids: Iterable[str], final_text_hints: Dict[str, str],
                 latest_turn_ended: bool = False,
                 agent_stops: Optional[Dict[Tuple[str, str], Optional[str]]] = None):
        self.session_id = session_id
        self.latest_turn_ended = latest_turn_ended
        self.agent_stops = dict(agent_stops or {})
        self.agent_meta = agent_meta or {}
        self.ended = set(p for p in ended_prompt_ids if p)
        self.final_hints = {k: v for k, v in (final_text_hints or {}).items() if k and v}
        self.model = SessionModel()
        self.by_uuid: Dict[str, Dict[str, Any]] = {}
        self.api_requests: Dict[str, Dict[str, Any]] = {}
        self.tool_results: Dict[str, Dict[str, Any]] = {}
        self.context_pid: Dict[int, Optional[str]] = {}     # record order -> turn current there
        self.first_stamped: Dict[str, str] = {}             # prompt id -> earliest record time carrying it
        self.main_turn_ids: Set[str] = set()                # prompt ids the main conversation carries
        self.stop_summary_runs: Dict[Tuple[Any, str], str] = {}   # (toolUseID, command) -> run id
        self.stop_attachment_runs: Set[Tuple[Any, str]] = set()
        self.attachment_children: Dict[str, List[str]] = {}    # record uuid -> attachment records chained to it
        self.mention_attachments: Dict[str, Dict[str, Any]] = {}  # attachment uuid -> a file or folder record
        self.local_command_records: List[Dict[str, Any]] = []
        self.workflow_launches: Dict[str, ToolCall] = {}   # workflow run id -> its launching call
        self.saw_system_local_command = False
        self.local_command_ids: Set[str] = set()            # uuids of system command records counted

    # -- helpers -------------------------------------------------------------------------
    def agent_of(self, rec: Dict[str, Any]) -> Optional[str]:
        """The agent a record belongs to; None for the main conversation. Very old versions
        wrote agent records into the main file with no agent id: they become one agent per
        session, never one id shared by every session."""
        agent = rec.get("_agent_id") or rec.get("agentId")
        if agent:
            return str(agent)
        return f"sidechain-{self.session_id}" if rec.get("isSidechain") else None

    def turn(self, pid: str, order: int) -> Turn:
        t = self.model.turns.get(pid)
        if t is None:
            t = Turn(jsonl_prompt_id=pid, order=order)
            self.model.turns[pid] = t
        return t

    def chain_pid(self, rec: Dict[str, Any]) -> Optional[str]:
        current = rec
        for _ in range(_MAX_CHAIN):
            pid = current.get("promptId")
            if pid:
                return pid
            parent = current.get("parentUuid")
            if not parent:
                return None
            current = self.by_uuid.get(parent)
            if current is None:
                return None
        return None

    def note_fields(self, rec: Dict[str, Any]) -> None:
        name = rec.get("type") or "?"
        if rec.get("subtype"):
            name = f"{name}:{rec['subtype']}"
        if name == "attachment" and isinstance(rec.get("attachment"), dict):
            name = f"attachment:{rec['attachment'].get('type')}"
        if rec.get("_agent_id") or rec.get("agentId"):
            name += "@agent"
        self.model.record_types.setdefault(name, set()).update(
            k for k in rec.keys() if not k.startswith("_"))

    def checked(self, rec: Any) -> Optional[Dict[str, Any]]:
        """The record with every field this parser reads in a type Claude Code writes it
        in (_RECORD_FIELDS, _MESSAGE_FIELDS); a field of another type counts as missing,
        which every rule tolerates. None for a line that is not an object."""
        if not isinstance(rec, dict):
            self.model.skipped_records += 1
            return None
        bad = [k for k, allowed in _RECORD_FIELDS.items() if rec.get(k) is not None and not _fits(rec[k], allowed)]
        message = rec.get("message")
        bad_message = [] if not isinstance(message, dict) else [
            k for k, allowed in _MESSAGE_FIELDS.items() if message.get(k) is not None and not _fits(message[k], allowed)]
        content = message.get("content") if isinstance(message, dict) else None
        bad_items = isinstance(content, list) and any(not isinstance(item, (dict, str)) for item in content)
        if not (bad or bad_message or bad_items):
            return rec
        rec = {k: v for k, v in rec.items() if k not in bad}
        if bad_message or bad_items:
            message = {k: v for k, v in message.items() if k not in bad_message}
            if bad_items:
                message["content"] = [item for item in content if isinstance(item, (dict, str))]
            rec["message"] = message
        for name in bad + [f"message.{k}" for k in bad_message] + (["message.content[]"] if bad_items else []):
            self.model.unexpected_fields[name] = self.model.unexpected_fields.get(name, 0) + 1
        return rec

    # -- pass 1: every record in read order ----------------------------------------------
    def read(self, events: List[Dict[str, Any]]) -> None:
        events = [rec for rec in (self.checked(r) for r in events) if rec is not None]
        for rec in events:
            uid = rec.get("uuid")
            if uid:
                self.by_uuid[uid] = rec
            if rec.get("type") == "api-request" and rec.get("id"):
                self.api_requests[rec["id"]] = rec
            stamped, when = rec.get("promptId"), rec.get("timestamp")
            if stamped and isinstance(when, str) and when and (
                    stamped not in self.first_stamped or when < self.first_stamped[stamped]):
                self.first_stamped[stamped] = when
            if stamped and self.agent_of(rec) is None:
                self.main_turn_ids.add(stamped)

        main_pid: Optional[str] = None
        agent_pid: Dict[str, Optional[str]] = {}
        for order, rec in enumerate(events):
            try:
                main_pid = self.read_one(order, rec, main_pid, agent_pid)
            except Exception:
                # A shape this parser does not know: this record is skipped and counted, the
                # rest of the session is still read (a failed read saves no position, so it
                # would fail again at every later read).
                self.model.skipped_records += 1
        self.drop_duplicate_stop_runs()

        if not self.saw_system_local_command:
            for rec, cls in self.local_command_records:
                self.add_event(rec.get("uuid"), "local_command", cls.command_name, rec.get("promptId"),
                               {}, rec.get("timestamp"))

    def read_one(self, order: int, rec: Dict[str, Any], main_pid: Optional[str],
                 agent_pid: Dict[str, Optional[str]]) -> Optional[str]:
        """One record of pass 1. Returns the main conversation's turn after it."""
        self.note_fields(rec)
        agent_id = self.agent_of(rec)
        rtype = rec.get("type")
        if agent_id is None:
            if rec.get("entrypoint"):
                self.model.entrypoint = rec.get("entrypoint")
            if rec.get("version"):
                self.model.client_version = rec.get("version")
        if rtype == "user":
            pid = rec.get("promptId")
            if agent_id is None:
                self.main_user(rec, order, main_pid)
                if pid:
                    main_pid = pid
                elif not kinds.is_tool_result(rec):
                    cls = kinds.classify_user_record(rec)
                    if cls is not None and cls.opens_turn and rec.get("uuid"):
                        main_pid = rec["uuid"]     # a client without prompt ids
            else:
                self.agent_user(rec, agent_id)
                if pid:
                    agent_pid[agent_id] = pid
        elif rtype == "assistant":
            self.context_pid[order] = main_pid if agent_id is None else agent_pid.get(agent_id)
            self.assistant(rec, order, agent_id)
        elif rtype == "attachment" and agent_id is None:
            self.attachment(rec, main_pid)
        elif rtype == "system" and agent_id is None:
            self.system(rec, main_pid)
        elif rtype == "ai-title" and rec.get("aiTitle"):
            self.model.ai_title = rec["aiTitle"]
        elif rtype == "custom-title" and rec.get("customTitle"):
            self.model.custom_title = rec["customTitle"]
        elif rtype == "cost-state":
            self.cost_state(rec)
        return main_pid

    def main_user(self, rec: Dict[str, Any], order: int, running_pid: Optional[str]) -> None:
        pid = rec.get("promptId")
        text = kinds.record_text(rec)
        reason = kinds.interrupt_reason(text)
        if reason and pid:
            self.turn(pid, order).interrupt_reason = reason
            return
        if kinds.is_tool_result(rec):
            self.collect_tool_results(rec, pid)
            return
        if pid in self.model.turns and kinds.is_local_output(text):
            # Output of a built-in command on a turn opened as a slash command: that turn
            # was a built-in command after all (close_turns). Never opens a turn itself.
            self.model.turns[pid].has_local_output = True
        cls = kinds.classify_user_record(rec)
        if cls is None:
            return
        if cls.kind == kinds.COMPACTION_SUMMARY:
            if pid:
                self.turn(pid, order).compacted = True
            return
        if cls.kind == kinds.SHELL_INPUT:
            self.add_event(rec.get("uuid"), "shell_input", None, pid, {}, rec.get("timestamp"))
            return
        if cls.kind == kinds.LOCAL_COMMAND:
            self.local_command_records.append((rec, cls))
            return
        key = pid or rec.get("uuid")
        if not key:
            return
        if cls.kind == kinds.COORDINATOR:
            self.add_input(key, cls, None, rec.get("timestamp"))
            return
        existing = self.model.turns.get(key)
        if existing is not None and existing.opener is not None:
            # A second input in a turn that already has its opener: a peer message or a
            # report delivered inside a running human turn.
            if cls.kind in (kinds.TASK_NOTIFICATION, kinds.PEER_MESSAGE):
                self.add_input(key, cls, None, rec.get("timestamp"))
            return
        for other in self.model.turns.values():
            if other.jsonl_prompt_id != key and other.order < order:
                other.later_opener_seen = True
        t = self.turn(key, order)
        t.opener = rec
        t.kind = cls.kind
        t.text = cls.text
        t.command_name = cls.command_name
        t.launch_tool_use_id = cls.launch_tool_use_id
        t.task_id = cls.task_id
        t.timestamp = rec.get("timestamp")

    def collect_tool_results(self, rec: Dict[str, Any], pid: Optional[str]) -> None:
        content = (rec.get("message") or {}).get("content") or []
        for item in content:
            if not isinstance(item, dict) or item.get("type") != "tool_result":
                continue
            tuid = item.get("tool_use_id")
            if not tuid:
                continue
            self.tool_results[tuid] = {
                "pid": pid,
                "timestamp": rec.get("timestamp"),
                "text": _result_text(item),
                "is_error": bool(item.get("is_error")),
                "meta": rec.get("toolUseResult"),
                "denial_kind": rec.get("toolDenialKind"),
            }

    def agent_user(self, rec: Dict[str, Any], agent_id: str) -> None:
        if kinds.is_tool_result(rec):
            self.collect_tool_results(rec, rec.get("promptId"))
        agent = self.agent(agent_id, rec)
        pid = rec.get("promptId")
        if pid:
            run = agent.runs.get(pid)
            if run is None:
                run = AgentRun(agent_id=agent_id, jsonl_prompt_id=pid, order=len(agent.runs))
                agent.runs[pid] = run
            self.stretch(run, rec.get("timestamp"))

    def agent(self, agent_id: str, rec: Optional[Dict[str, Any]] = None) -> Agent:
        agent = self.model.agents.get(agent_id)
        if agent is None:
            agent = Agent(agent_id=agent_id, meta=dict(self.agent_meta.get(agent_id) or {}))
            self.model.agents[agent_id] = agent
        if rec is not None and rec.get("_workflow_id") and not agent.workflow_id:
            agent.workflow_id = rec["_workflow_id"]
        return agent

    @staticmethod
    def stretch(run: AgentRun, ts: Optional[str]) -> None:
        if not ts:
            return
        if run.started_at is None or ts < run.started_at:
            run.started_at = ts
        if run.ended_at is None or ts > run.ended_at:
            run.ended_at = ts

    def assistant(self, rec: Dict[str, Any], order: int, agent_id: Optional[str]) -> None:
        message = rec.get("message")
        if not isinstance(message, dict):
            return
        mid = message.get("id") or rec.get("uuid")
        if not mid:
            return
        msg = self.model.messages.get(mid)
        if msg is None:
            msg = AssistantMsg(message_id=mid, agent_id=agent_id, order=order, uuid=rec.get("uuid"),
                               parent_uuid=rec.get("parentUuid"), timestamp=rec.get("timestamp") or "")
            self.model.messages[mid] = msg
            msg.jsonl_prompt_id = self.chain_pid(rec) or self.context_pid.get(order)
        if agent_id:
            self.agent(agent_id, rec)
        model_name = message.get("model") or ""
        if model_name:
            msg.model = model_name
        msg.is_synthetic = msg.is_synthetic or model_name == "<synthetic>"
        msg.is_api_error = msg.is_api_error or bool(rec.get("isApiErrorMessage"))
        msg.request_id = msg.request_id or rec.get("requestId")
        msg.request_ref = msg.request_ref or rec.get("requestRef")
        msg.requested_model = msg.requested_model or rec.get("requestedModel")
        msg.effort = msg.effort or rec.get("effort")
        duration = _int(rec.get("thinkingDurationMs"))
        if duration is not None:
            msg.thinking_duration_ms = max(duration, msg.thinking_duration_ms or 0)
        if message.get("usage"):
            msg.usage = message["usage"]
        if message.get("stop_reason"):
            msg.stop_reason = message["stop_reason"]
        for item in message.get("content") or []:
            if not isinstance(item, dict):
                continue
            kind = item.get("type")
            if kind == "text" and (item.get("text") or "").strip():
                piece = item["text"].strip()
                msg.text = f"{msg.text}\n\n{piece}" if msg.text else piece
            elif kind in ("thinking", "redacted_thinking"):
                msg.has_thinking = True
                if (item.get("thinking") or "").strip():
                    msg.thinking_texts.append(item["thinking"].strip())
            elif kind == "tool_use" and item.get("id") and item["id"] not in self.model.tools:
                tuid = item["id"]
                msg.tool_use_ids.append(tuid)
                self.model.tools[tuid] = ToolCall(
                    tool_use_id=tuid, name=item.get("name", ""), message_id=mid, agent_id=agent_id,
                    input=item.get("input", {}), uuid=rec.get("uuid"), parent_uuid=rec.get("parentUuid"),
                    started_at=rec.get("timestamp"), first_in_message=len(msg.tool_use_ids) == 1)

    def attachment(self, rec: Dict[str, Any], running_pid: Optional[str]) -> None:
        att = rec.get("attachment")
        if not isinstance(att, dict):
            return
        att_type = att.get("type") or ""
        uid, parent = rec.get("uuid"), rec.get("parentUuid")
        if isinstance(uid, str) and isinstance(parent, str):
            self.attachment_children.setdefault(parent, []).append(uid)
            if att_type in _MENTION_ATTACHMENTS:
                self.mention_attachments[uid] = att
        if att_type == "queued_command":
            cls = kinds.classify_queued_command(att)
            pid = self.chain_pid(rec) or running_pid
            self.add_input(pid, cls, att.get("delivery_id") or att.get("source_uuid"),
                           att.get("timestamp") or rec.get("timestamp"))
        elif att_type in _HOOK_OUTCOMES:
            tag = hook_command_tag(att.get("command") or "")
            if tag and rec.get("uuid"):
                self.model.hook_runs[rec["uuid"]] = HookRun(
                    run_id=rec["uuid"], hook_event=att.get("hookEvent"), hook_command=tag,
                    outcome=_HOOK_OUTCOMES[att_type], duration_ms=_int(att.get("durationMs")),
                    timestamp=rec.get("timestamp"))
                if att.get("hookEvent") == "Stop" and isinstance(att.get("toolUseID"), str):
                    self.stop_attachment_runs.add((att["toolUseID"], tag))

    def drop_duplicate_stop_runs(self) -> None:
        """A Stop hook run recorded both in the Stop summary and as its own attachment (the
        same toolUseID and command) is counted once, from the attachment."""
        for key, run_id in self.stop_summary_runs.items():
            if key in self.stop_attachment_runs:
                self.model.hook_runs.pop(run_id, None)

    def system(self, rec: Dict[str, Any], running_pid: Optional[str]) -> None:
        sub = rec.get("subtype")
        uid = rec.get("uuid")
        ts = rec.get("timestamp")
        if sub == "local_command":
            self.saw_system_local_command = True
            run = rec.get("commandRun") if isinstance(rec.get("commandRun"), dict) else {}
            tagged = kinds.tags(str(rec.get("content") or "")).get("command-name")
            name = (run.get("command") or tagged or "").lstrip("/") or None
            # Claude Code can write one command as two records: the command, then its output
            # (with no command name of its own) as the command's child. One command, one event.
            parent = self.model.events.get(rec.get("parentUuid") or "")
            if (parent is not None and parent.event_type == "local_command" and not tagged
                    and parent.event_id in self.local_command_ids):
                if parent.name is None:
                    parent.name = name
                return
            self.add_event(uid, "local_command", name, None, {}, ts)
            if uid:
                self.local_command_ids.add(uid)
        elif sub == "compact_boundary":
            meta = rec.get("compactMetadata") if isinstance(rec.get("compactMetadata"), dict) else {}
            details = {k: meta.get(k) for k in ("trigger", "preTokens", "postTokens", "durationMs")
                       if meta.get(k) is not None}
            self.add_event(uid, "compaction", meta.get("trigger"), running_pid, details, ts)
        elif sub == "api_error":
            err = rec.get("error") if isinstance(rec.get("error"), dict) else {}
            details = {"retry_attempt": rec.get("retryAttempt"), "max_retries": rec.get("maxRetries"),
                       "network_down": err.get("isNetworkDown"), "status": err.get("status")}
            self.add_event(uid, "api_error", None, running_pid,
                           {k: v for k, v in details.items() if v is not None}, ts)
        elif sub == "informational":
            ending = rec.get("promptSubmitEnding") if isinstance(rec.get("promptSubmitEnding"), dict) else {}
            inner = ending.get("ending") if isinstance(ending.get("ending"), dict) else {}
            if inner.get("kind") == "blocked_by_hook":
                # Claude Code writes no record of the prompt itself (and this record's parent is
                # whatever came before: often the running turn's last tool result), so the
                # quoted prompt is the only trace: what our own hook stored for it is removed
                # at ingest, and a turn opened by that text is marked blocked (mark_blocked_turns).
                quoted = _quoted_prompt(rec.get("content"))
                if quoted is not None:
                    self.model.blocked.append(BlockedPrompt(text=quoted, running_pid=running_pid,
                                                            timestamp=ts if isinstance(ts, str) else ""))
                # Named by the hook that blocked it (hookSource, e.g. `plugin:<name>`; absent in
                # older clients). Its reason text is not kept: another hook's reason can repeat
                # the blocked prompt.
                source, kept = inner.get("hookSource"), ending.get("promptKept")
                self.add_event(uid, "prompt_blocked", source if isinstance(source, str) and source else None, None,
                               {"prompt_kept": kept} if isinstance(kept, bool) else {}, ts)
        elif sub == "stop_hook_summary":
            # One entry per Stop hook; failedHookErrorIndexes names the ones that failed. The
            # same run can also have its own hook attachment (same toolUseID): that one is
            # kept (drop_duplicate_stop_runs), it also tells a cancelled run apart.
            failed = rec.get("failedHookErrorIndexes") if isinstance(rec.get("failedHookErrorIndexes"), list) else []
            for i, info in enumerate(rec.get("hookInfos") or []):
                if not isinstance(info, dict):
                    continue
                tag = hook_command_tag(info.get("command") or "")
                if tag and uid:
                    run_id = f"{uid}:{i}"
                    self.model.hook_runs[run_id] = HookRun(
                        run_id=run_id, hook_event="Stop", hook_command=tag,
                        outcome="error" if i in failed else "success",
                        duration_ms=_int(info.get("durationMs")), timestamp=ts)
                    if isinstance(rec.get("toolUseID"), str):
                        self.stop_summary_runs[(rec["toolUseID"], tag)] = run_id

    def cost_state(self, rec: Dict[str, Any]) -> None:
        """Claude Code's own cost record. It has no timestamp: one Claude Code process rewrites
        it with growing totals, so it is keyed by the process start and the last one read
        wins."""
        start = rec.get("startTime")
        key = str(start) if start is not None else "unknown"
        usage = rec.get("modelUsage") if isinstance(rec.get("modelUsage"), dict) else {}
        by_model = {}
        for model_name, u in usage.items():
            if isinstance(u, dict):
                by_model[model_name] = {
                    "cost_usd": u.get("costUSD"), "input_tokens": u.get("inputTokens"),
                    "output_tokens": u.get("outputTokens"), "cache_read_tokens": u.get("cacheReadInputTokens"),
                    "cache_creation_5m_tokens": u.get("cacheCreationEphemeral5mInputTokens"),
                    "cache_creation_1h_tokens": u.get("cacheCreationEphemeral1hInputTokens"),
                    "web_search_requests": u.get("webSearchRequests")}
        self.model.costs[key] = {
            "process_start": start, "total_cost_usd": rec.get("totalCostUSD"),
            "has_unknown_model_cost": rec.get("hasUnknownModelCost"),
            "wall_duration_ms": _int(rec.get("totalDuration")), "api_duration_ms": _int(rec.get("totalAPIDuration")),
            "api_duration_without_retries_ms": _int(rec.get("totalAPIDurationWithoutRetries")),
            "tool_duration_ms": _int(rec.get("totalToolDuration")),
            "lines_added": _int(rec.get("totalLinesAdded")), "lines_removed": _int(rec.get("totalLinesRemoved")),
            "cost_by_model": by_model}

    def add_event(self, event_id: Optional[str], event_type: str, name: Optional[str],
                  pid: Optional[str], details: Dict[str, Any], ts: Optional[str]) -> None:
        if not event_id:
            return
        self.model.events[event_id] = SessionEvent(event_id=event_id, event_type=event_type, name=name,
                                                   jsonl_prompt_id=pid, details=details, timestamp=ts)

    def add_input(self, pid: Optional[str], cls: "kinds.Classified", delivery_id: Optional[str],
                  ts: Optional[str]) -> None:
        kind = cls.kind
        if kind in (kinds.TYPED_PROMPT, kinds.QUEUED_PROMPT, kinds.SLASH_COMMAND):
            kind = kinds.MID_TURN_MESSAGE
        text = cls.text or ""
        input_id = turn_input_id(self.session_id, pid, kind, text)
        self.model.inputs[input_id] = TurnInput(
            input_id=input_id, jsonl_prompt_id=pid, kind=kind, text=text, text_hash=text_hash(text),
            delivery_id=delivery_id, timestamp=ts)

    # -- pass 2: links that need everything read -----------------------------------------
    def place_agent_requests(self) -> None:
        """Move an agent's request to the turn that was current when it was made, when the
        session had moved on past its chain's turn (see the module docstring). Only ever
        moves a request later; main-conversation requests keep their chain's turn."""
        # Turns are the main conversation's prompt ids (a workflow's agents carry ids of their
        # own that are no turn); each starts at the earliest record, in any file, carrying it.
        starts = sorted((when, pid) for pid, when in self.first_stamped.items() if pid in self.main_turn_ids)
        if len(starts) < 2:
            return
        times = [when for when, _ in starts]
        for msg in self.model.messages.values():
            if msg.agent_id is None or not msg.jsonl_prompt_id or not msg.timestamp:
                continue
            own = self.first_stamped.get(msg.jsonl_prompt_id)
            at = bisect.bisect_right(times, msg.timestamp) - 1
            if own is not None and at >= 0 and starts[at][0] > own:
                msg.jsonl_prompt_id = starts[at][1]

    def mark_blocked_turns(self) -> None:
        """A turn whose opener is a blocked prompt (its quoted text, written shortly before the
        notice) and that never ran is blocked: it never becomes a prompt row. Claude Code has
        not been seen writing such a record; this keeps a version that does from storing it."""
        for blocked in self.model.blocked:
            quoted = kinds.clean_prompt_text(blocked.text)
            at = _parse_ms(blocked.timestamp)
            for turn in self.model.turns.values():
                opened = _parse_ms((turn.opener or {}).get("timestamp"))
                if (turn.opener is None or turn.messages or at is None or opened is None
                        or not 0 <= at - opened <= _BLOCKED_OPENER_SECONDS * 1000):
                    continue
                if kinds.clean_prompt_text(kinds.record_text(turn.opener)) == quoted:
                    turn.blocked = True

    def link(self) -> None:
        self.place_agent_requests()
        for msg in sorted(self.model.messages.values(), key=lambda m: m.order):
            req = self.api_requests.get(msg.request_ref or "")
            if req:
                params = req.get("params") if isinstance(req.get("params"), dict) else {}
                output = params.get("output_config") if isinstance(params.get("output_config"), dict) else {}
                msg.query_source = req.get("querySource")
                msg.requested_model = msg.requested_model or params.get("model")
                msg.effort = msg.effort or output.get("effort")
            if msg.agent_id is None:
                if msg.jsonl_prompt_id:
                    self.turn(msg.jsonl_prompt_id, msg.order).messages.append(msg)
            else:
                agent = self.agent(msg.agent_id)
                pid = msg.jsonl_prompt_id
                if pid:
                    run = agent.runs.get(pid)
                    if run is None:
                        run = AgentRun(agent_id=msg.agent_id, jsonl_prompt_id=pid, order=len(agent.runs))
                        agent.runs[pid] = run
                    run.message_ids.append(msg.message_id)
                    self.stretch(run, msg.timestamp)
                if msg.model and msg.model != "<synthetic>":
                    agent.model = msg.model

        for tool in self.model.tools.values():
            msg = self.model.messages.get(tool.message_id)
            if msg is not None:
                tool.model = msg.model
            result = self.tool_results.get(tool.tool_use_id)
            tool.jsonl_prompt_id = (msg.jsonl_prompt_id if msg else None) or (result or {}).get("pid")
            if result is not None:
                tool.has_result = True
                tool.ended_at = result["timestamp"]
                tool.result_text = result["text"]
                tool.is_error = result["is_error"]
                tool.result_meta = result["meta"]
                start, end = _parse_ms(tool.started_at), _parse_ms(tool.ended_at)
                if start is not None and end is not None and end >= start:
                    tool.duration_ms = int(round(end - start))
                denial = result["denial_kind"]
                if not denial and (result["meta"] == "User rejected tool use"
                                   or result["text"].startswith(_DENIED_TEXT)):
                    denial = "user-rejected"
                if denial:
                    tool.status, tool.denial_kind = "denied", denial
                elif tool.is_error:
                    tool.status = "error"
                else:
                    tool.status = "completed"
            if tool.name in AGENT_TOOL_NAMES and isinstance(tool.result_meta, dict):
                agent_id = tool.result_meta.get("agentId")
                if agent_id:
                    agent = self.agent(str(agent_id))
                    agent.parent_tool_use_id = tool.tool_use_id
                    agent.link_method = "tool_result"
                    agent.reported = tool.result_meta
            if tool.agent_id is None and isinstance(tool.result_meta, dict) and tool.result_meta.get("runId"):
                self.workflow_launches[str(tool.result_meta["runId"])] = tool

        self.link_workflow_agents()
        for tool in self.model.tools.values():
            if tool.agent_id:
                run = self.agent(tool.agent_id).runs.get(tool.jsonl_prompt_id or "")
                if run is not None:
                    run.tool_use_ids.append(tool.tool_use_id)

        self.mark_blocked_turns()      # after every message is on its turn: a turn that ran is never blocked
        self.link_prompt_attachments()
        self.close_turns()
        self.assign_roles()
        self.finish_agents()

    def link_prompt_attachments(self) -> None:
        """What each prompt attached (Turn.attachments): pasted images and documents (their
        type and media type), then the files and folders Claude Code added for its `@` mentions:
        the attachment records chained from the prompt line whose path a mention in the prompt
        names. Files Claude Code restores after a compaction chain from the summary, and no
        mention names them."""
        from src.common.prompt_attachments import find_mentions, mention_targets
        for turn in self.model.turns.values():
            opener = turn.opener
            if not isinstance(opener, dict):
                continue
            message = opener.get("message") if isinstance(opener.get("message"), dict) else {}
            content = message.get("content")
            found: List[Dict[str, Any]] = []
            for block in content if isinstance(content, list) else []:
                if isinstance(block, dict) and block.get("type") in ("image", "document"):
                    source = block.get("source") if isinstance(block.get("source"), dict) else {}
                    media = source.get("media_type")
                    found.append({"type": block["type"], "media_type": media if isinstance(media, str) else None})
            cwd = opener.get("cwd") if isinstance(opener.get("cwd"), str) else None
            targets = {t for name in find_mentions(kinds.content_text(content)) for t in mention_targets(name, cwd)}
            if targets and isinstance(opener.get("uuid"), str):
                queue, seen = [opener["uuid"]], set()
                while queue and len(seen) < _MAX_ATTACHMENT_CHAIN:
                    for child in self.attachment_children.get(queue.pop(0), []):
                        if child in seen:
                            continue
                        seen.add(child)
                        queue.append(child)
                        att = self.mention_attachments.get(child)
                        path = (att.get("filename") or att.get("path")) if att else None
                        if isinstance(path, str) and os.path.normcase(os.path.normpath(path)) in targets:
                            entry = {"type": _MENTION_ATTACHMENTS[att["type"]], "file_path": path}
                            if entry not in found:
                                found.append(entry)
            turn.attachments = found

    def link_workflow_agents(self) -> None:
        """A workflow agent's records carry whichever main prompt id was current when each was
        written, so they are no key. The workflow's launching call (its tool result names
        the workflow: toolUseResult.runId = the workflow folder) is: all of the agent's work
        belongs to that call's turn, as one run."""
        for agent in self.model.agents.values():
            launch = self.workflow_launches.get(agent.workflow_id or "")
            if launch is None or not launch.jsonl_prompt_id:
                continue
            pid = launch.jsonl_prompt_id
            agent.parent_tool_use_id, agent.link_method = launch.tool_use_id, "workflow_launch"
            merged = AgentRun(agent_id=agent.agent_id, jsonl_prompt_id=pid, order=0)
            for run in agent.runs.values():
                merged.message_ids.extend(run.message_ids)
                self.stretch(merged, run.started_at)
                self.stretch(merged, run.ended_at)
            agent.runs = {pid: merged}
            for msg in self.model.messages.values():
                if msg.agent_id == agent.agent_id:
                    msg.jsonl_prompt_id = pid
            for tool in self.model.tools.values():
                if tool.agent_id == agent.agent_id:
                    tool.jsonl_prompt_id = pid

    def close_turns(self) -> None:
        if self.latest_turn_ended:
            opened = [t for t in self.model.turns.values() if t.opener is not None]
            if opened:
                self.ended.add(max(opened, key=lambda t: t.order).jsonl_prompt_id)
        for t in self.model.turns.values():
            t.messages.sort(key=lambda m: m.order)
            last = t.messages[-1] if t.messages else None
            if last is not None and last.is_api_error:
                t.api_error = True
            ends_here = last is not None and not last.tool_use_ids and (
                (last.stop_reason in _ENDING_STOP_REASONS) or last.is_api_error or last.is_synthetic)
            t.closed = bool(t.interrupt_reason or t.later_opener_seen or ends_here
                            or t.jsonl_prompt_id in self.ended)
        # A command line with only local output and no model turn was a built-in command
        # missing from BUILTIN_LOCAL_COMMANDS: an event, not a turn.
        for pid, t in list(self.model.turns.items()):
            if t.kind == kinds.SLASH_COMMAND and not t.messages and t.has_local_output:
                self.add_event((t.opener or {}).get("uuid") or pid, "local_command", t.command_name, pid, {},
                               t.timestamp)
                del self.model.turns[pid]
        for tool in self.model.tools.values():
            if tool.status is None:
                owner = self.model.turns.get(tool.jsonl_prompt_id or "")
                if owner is not None and owner.interrupt_reason:
                    tool.status = "interrupted"

    def assign_roles(self) -> None:
        """The final reply of each closed turn:
          1. the message whose text is the Stop hook's last_assistant_message (2.1.196+);
          2. an interrupted turn, or one an API error ended: the last thing Claude said;
          3. else the last message that ended the turn (no tool call, an ending stop reason):
             a message that called a tool is narration, never the reply;
          4. else, for a client that records no stop reasons at all, the last text message.
        A newest turn with no such message yet is final_pending: the transcript has not caught
        up with the end the hook reported, so no reply is chosen now (a later read does)."""
        for t in self.model.turns.values():
            texts = [m for m in t.messages if m.text or m.is_synthetic or m.is_api_error]
            final = None
            t.final_pending = False
            if t.closed:
                candidates = [m for m in texts if m.text and not m.is_synthetic and not m.is_api_error]
                hint = self.final_hints.get(t.jsonl_prompt_id)
                if hint:
                    want = re.sub(r"\s+", " ", hint).strip()
                    for m in reversed(candidates):
                        if re.sub(r"\s+", " ", m.text).strip() == want:
                            final = m
                            break
                if final is None and candidates:
                    if t.interrupt_reason or t.api_error:
                        final = candidates[-1]
                    elif any(m.stop_reason for m in candidates):
                        ended = [m for m in candidates
                                 if not m.tool_use_ids and m.stop_reason in _ENDING_STOP_REASONS]
                        final = ended[-1] if ended else None
                    else:
                        final = candidates[-1]
                t.final_pending = (final is None and bool(hint or candidates) and not t.later_opener_seen
                                   and not t.interrupt_reason and not t.api_error)
            for seq, m in enumerate(t.messages, start=1):
                m.seq = seq
                if m.is_synthetic:
                    m.role = "synthetic"
                elif m.is_api_error:
                    m.role = "api_error"
                elif m.text:
                    m.role = "final" if m is final else "narration"

    def hand_back_text(self, run) -> str:
        """The report of the run's last hand-back call ({"message": text}), or ''."""
        for tool_use_id in reversed(run.tool_use_ids):
            call = self.model.tools.get(tool_use_id)
            if call is not None and call.name == HAND_BACK_TOOL and isinstance(call.input, dict):
                text = call.input.get("message")
                if isinstance(text, str) and text.strip():
                    return text
        return ""

    def finish_agents(self) -> None:
        for agent in self.model.agents.values():
            meta = agent.meta or {}
            if not agent.parent_tool_use_id and meta.get("toolUseId"):
                agent.parent_tool_use_id = meta["toolUseId"]
                agent.link_method = "meta"
            if not agent.parent_tool_use_id and agent.workflow_id:
                agent.link_method = "workflow"
            runs = sorted(agent.runs.values(), key=lambda r: (r.started_at or "", r.order))
            for index, run in enumerate(runs):
                run.order = index
                msgs = [self.model.messages[m] for m in run.message_ids if m in self.model.messages]
                msgs.sort(key=lambda m: m.order)
                texts = [m for m in msgs if m.text and not m.is_synthetic]
                stopped = (agent.agent_id, run.jsonl_prompt_id) in self.agent_stops
                hint = self.agent_stops.get((agent.agent_id, run.jsonl_prompt_id)) or ""
                final = texts[-1] if texts else None
                if hint.strip():
                    want = re.sub(r"\s+", " ", hint).strip()
                    final = next((m for m in reversed(texts) if re.sub(r"\s+", " ", m.text).strip() == want), final)
                run.final_text = hint if hint.strip() else (final.text if final else "")
                # A subagent can end by handing its report back through a tool call instead of
                # a reply: that report is what the main conversation received.
                handed = self.hand_back_text(run)
                if handed:
                    run.final_text = handed
                for seq, m in enumerate(msgs, start=1):
                    m.seq = seq
                    if m.is_synthetic:
                        m.role = "synthetic"
                    elif m.is_api_error:
                        m.role = "api_error"
                    elif m.text:
                        m.role = "narration"
                latest = index == len(runs) - 1
                turn = self.model.turns.get(run.jsonl_prompt_id)
                if stopped or not latest:
                    run.status = "completed"
                elif meta.get("finished") or (isinstance(agent.reported, dict)
                                               and agent.reported.get("status") == "completed"):
                    run.status = "completed"
                elif turn is not None and turn.interrupt_reason:
                    run.status = "interrupted"
                else:
                    run.status = "running"
                if run.status == "completed" and final is not None:
                    final.role = "final"


def parse_session(events: List[Dict[str, Any]], session_id: str = "",
                  agent_meta: Optional[Dict[str, Dict[str, Any]]] = None,
                  ended_prompt_ids: Iterable[str] = (),
                  final_text_hints: Optional[Dict[str, str]] = None,
                  latest_turn_ended: bool = False,
                  agent_stops: Optional[Dict[Tuple[str, str], Optional[str]]] = None) -> SessionModel:
    """Build the SessionModel of one read.

    ended_prompt_ids: turns a hook said are over (Stop, StopFailure, Interrupt), so their
    last text is final even when the transcript does not show the end yet.
    final_text_hints: {prompt id: the hook's last_assistant_message}, to pick the final
    reply exactly when two messages could be.
    latest_turn_ended: a Stop hook that names no turn (clients before 2.1.196): the latest
    turn of the read is over.
    agent_stops: {(agent id, prompt id): the agent-stop hook's final text} for runs that hook
    ended (src/common/agent_facts.py): completed, and that text is their final text.
    """
    builder = _Builder(session_id, agent_meta or {}, ended_prompt_ids, final_text_hints or {},
                       latest_turn_ended, agent_stops)
    builder.read(events)
    builder.link()
    return builder.model
