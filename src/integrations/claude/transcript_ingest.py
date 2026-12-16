"""
SessionModel (transcript_parser.parse_session) -> database rows.

The one place where a read of a Claude Code transcript becomes rows, whoever reads it:
the Stop hook, the Interrupt hook, the recovery pass at the next prompt and SessionEnd.

Linking rules (every one by Claude Code's own ids):
  1. A turn is bound to the session's USER_PROMPT row that carries its prompt id
     (stored by UserPromptSubmit). A turn a hook blocked gets no row. A client without hook
     prompt ids gets a text match among the session's unbound rows (a client with them:
     only the exact text an older plugin copy stored at the same moment). Otherwise a row is
     created from the transcript, with the prompt_id every writer derives for the turn
     (src/common/prompt_identity.py), for a human turn, and for a turn Claude Code started
     itself when message_kinds.SYSTEM_TURN_ROWS is on.
  2. A turn whose prompt id another session already owns is copied history (resume,
     fork): nothing of it is written again.
  3. Tool calls, messages, thinking and agent runs belong to the prompt row of their own
     turn (their records' prompt id; a tool call: the turn of the request that made it, so
     per prompt the legacy token tables sum to MODEL_REQUEST), never to "the latest
     prompt". One with no row to belong to is not written (counted in
     IngestResult.unlinked_tools) rather than linked to a guess.
  4. RESPONSE holds exactly one row per prompt: the main conversation's final reply.
     Every message with text is in ASSISTANT_MESSAGE with its role.
  5. Usage is counted once per model request (MODEL_REQUEST). On the legacy tables a
     request's usage is on its first tool call's TOOL_TOKENS row, and IO_TOKENS (one row per
     prompt) holds the turn's requests that called no tool.
  6. A turn that began before the database's capture_since (SYNC_SOURCE, set when a database
     that already held turns started the data capture: src/db/sync_change_log.py) is history
     an earlier build stored: like copied history, nothing of it is written again, so a later
     full read of an old transcript (SessionEnd, the capture sweep, a lost read position)
     leaves those turns exactly as they were stored. The same holds for session events, cost
     records and blocked prompts older than capture_since, and a read whose newest record is
     older writes nothing. A new database has no capture_since: everything it reads is new.

ingest_session() writes a parsed read and commits once, after every row, then saves
observations (which commit on their own). ingest_transcript() is what the hooks call: it
finds the transcript, reads what is new (or all of it), parses, writes, and saves the read
position only after the rows are stored, so a failed write is read again next time.
"""

import json
import os
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

from src.common.git_utils import resolve_git_branch
from src.common.logging import get_logger
from src.common.text_repair import fix_text
from src.common.time_utils import get_now_ist_iso, to_ist
from src.db import capture_writers as w
from src.integrations.claude import message_kinds as kinds
from src.integrations.claude.session_model import AssistantMsg, SessionModel, ToolCall, Turn

logger = get_logger(__name__)

MCP_OBS_TOOL = "mcp__plugin_claude-telemetry_cloudbyte__record_observation"


@dataclass
class IngestResult:
    """What one ingest wrote, for the hook's log line and the caller's follow-ups."""
    turns_bound: int = 0
    prompts_created: int = 0
    history_turns: int = 0
    responses: int = 0
    messages: int = 0
    requests: int = 0
    tools_new: int = 0
    tools_updated: int = 0
    unlinked_tools: int = 0
    before_start_turns: int = 0   # turns older than capture_since, not written again (rule 6)
    agents: int = 0
    inputs: int = 0
    events: int = 0
    hook_runs: int = 0
    costs: int = 0
    observations: int = 0
    # Final replies stored now: {jsonl prompt id: (prompt row id, reply text)}
    new_finals: Dict[str, tuple] = field(default_factory=dict)
    # Turns whose final reply should have been stored but was not (the caller re-reads them)
    held: Set[str] = field(default_factory=set)
    read: str = ""            # what the transcript read covered, for the log

    def summary(self) -> str:
        return (f"turns {self.turns_bound} (created {self.prompts_created}, history {self.history_turns}, "
                f"before capture start {self.before_start_turns}), "
                f"replies {self.responses}, messages {self.messages}, requests {self.requests}, "
                f"tools new {self.tools_new} updated {self.tools_updated} unlinked {self.unlinked_tools}, "
                f"agents {self.agents}, inputs {self.inputs}, events {self.events}, hook runs {self.hook_runs}, "
                f"cost records {self.costs}, "
                f"observations {self.observations}")


def _ist(ts: Any) -> Optional[str]:
    """IST time of a transcript timestamp; None stays None (to_ist would give 'now')."""
    return to_ist(ts) if ts else None


def _tool_json(value: Any) -> str:
    # The 0.1.53 Stop path stored JSON text of a JSON string; readers expect that.
    return json.dumps(json.dumps(value))


def _attachments_json(turn) -> Optional[str]:
    """USER_PROMPT.attachments for a turn: a JSON array of what the prompt attached (the shape
    Cursor rows use, `{type, file_path}`, plus `{type, media_type}` for pasted images and
    documents), or None when it attached nothing."""
    return json.dumps(turn.attachments) if getattr(turn, "attachments", None) else None


class _Ingest:
    def __init__(self, model: SessionModel, session_id: str, conn, cwd: Optional[str],
                 transcript_path: Optional[str], replace_finals: Iterable[str] = ()):
        self.model = model
        self.replace_finals = set(replace_finals)
        self.session_id = session_id
        self.conn = conn
        self.cur = conn.cursor()
        self.cwd = cwd
        self.transcript_path = transcript_path
        self.result = IngestResult()
        self.rows: Dict[str, Optional[str]] = {}    # jsonl prompt id -> the turn's own prompt row
        self.fallback: Dict[str, Optional[str]] = {}  # SYSTEM_TURN_ROWS off: where a system turn's work goes
        self.launch_rows: Dict[str, Optional[str]] = {}  # agent id -> prompt row of its launching call
        self.touched_rows: Set[str] = set()              # prompt rows whose IO_TOKENS to refresh
        self.pids_with_tools: Set[str] = {t.jsonl_prompt_id for t in model.tools.values() if t.jsonl_prompt_id}
        self.history: Set[str] = set()
        self.new_obs: List[tuple] = []
        from src.db.sync_change_log import capture_since
        self.capture_since: Optional[float] = capture_since(conn)   # rule 6; None: everything is new

    def before_start(self, ts: Any) -> bool:
        """Whether a record's time is before capture_since (rule 6). False without one, or for a
        record with no readable time (it is written as before)."""
        if self.capture_since is None or not ts:
            return False
        at = w._instant(ts)
        return at is not None and at < self.capture_since

    def mark_before_start(self) -> None:
        """Rule 6: every turn that began before capture_since joins the history set, so no writer
        touches it (its prompt row, reply, tools, messages, agent runs, inputs, outcome)."""
        if self.capture_since is None:
            return
        for turn in self.model.turns_in_order():
            if self.before_start(turn.timestamp or (turn.opener or {}).get("timestamp")):
                self.history.add(turn.jsonl_prompt_id)
                self.result.before_start_turns += 1

    def old_record(self, pid: Optional[str], ts: Any) -> bool:
        """A record of a turn this read does not hold, older than capture_since (rule 6)."""
        return (not pid or pid not in self.model.turns) and self.before_start(ts)

    # -- prompt rows ------------------------------------------------------------------
    def opener_cwd(self) -> Optional[str]:
        for turn in self.model.turns_in_order():
            if turn.opener and turn.opener.get("cwd"):
                return turn.opener["cwd"]
        return None

    def bind_turn(self, turn: Turn) -> None:
        pid = turn.jsonl_prompt_id
        if pid in self.history:          # older than capture_since (rule 6): left as stored
            self.rows[pid] = None
            return
        row = w.find_prompt_row(self.cur, self.session_id, pid)
        link = None
        if row is None and turn.opener is not None:
            if w.bound_in_another_session(self.cur, self.session_id, pid):
                self.history.add(pid)
                self.rows[pid] = None
                self.result.history_turns += 1
                return
            if turn.blocked:
                # A hook blocked it: it never ran and never gets a row, by text or otherwise.
                self.rows[pid] = None
                return
            if turn.kind in kinds.HUMAN_OPENER_KINDS:
                row = self.text_match(pid, turn)
                link = "text_match" if row else None
            if row is None and self.may_create(turn):
                row = self.create_prompt(turn)
        self.rows[pid] = row
        if row is None or turn.opener is None:
            return
        self.result.turns_bound += 1
        opener = turn.opener
        w.update_prompt_from_transcript(self.cur, row, {
            "uuid": opener.get("uuid"),
            "entrypoint": opener.get("entrypoint"), "client_version": opener.get("version"),
            "mode": opener.get("permissionMode"), "parent_uuid": opener.get("parentUuid"),
            "input_kind": turn.kind, "command_name": turn.command_name, "link_method": link,
            "attachments": _attachments_json(turn)})

    def may_create(self, turn: Turn) -> bool:
        """Whether the transcript may create a row for a turn no hook stored. Only a turn that
        ran: one with model work (a message, a tool call) or an interrupt marker. Never a
        prompt line alone: that is the prompt UserPromptSubmit is storing right now, or one a
        hook blocked (which must never be stored)."""
        if turn.blocked:
            return False
        if not (turn.kind in kinds.HUMAN_OPENER_KINDS
                or (turn.kind in kinds.SYSTEM_OPENER_KINDS and kinds.SYSTEM_TURN_ROWS)):
            return False
        return bool(turn.messages or turn.interrupt_reason or turn.jsonl_prompt_id in self.pids_with_tools)

    def text_match(self, pid: str, turn: Turn) -> Optional[str]:
        """A row stored without Claude's prompt id. For a client that sends no prompt id to
        hooks (before 2.1.196) or of unknown version: its UserPromptSubmit row, matched as before
        (exact, then substring). For a client that sends ids, only a row an older copy of the
        plugin stored: the same text, stored within prompt_match.NEAR_WINDOW_SECONDS of the
        transcript's prompt."""
        from src.common.prompt_identity import claude_sends_prompt_ids
        from src.core.prompt_match import find_db_prompt
        opener = turn.opener or {}
        sends_ids = claude_sends_prompt_ids(opener.get("version")) is True
        row = find_db_prompt(self.cur, self.session_id, None, fix_text(turn.text or ""),
                             exact_only=sends_ids, near=_ist(opener.get("timestamp")) if sends_ids else None)
        if row:
            w.bind_prompt(self.cur, row, pid, "text_match")
        return row

    def create_prompt(self, turn: Turn) -> Optional[str]:
        """A row for a turn no hook stored, with the id every writer derives for this turn
        (src/common/prompt_identity.py): a writer that got there first has the same row."""
        from src.common.prompt_identity import CLAUDE_CODE, prompt_row_id
        opener = turn.opener or {}
        text = fix_text(turn.text or "")
        if not text.strip():
            return None
        prompt_id = prompt_row_id(CLAUDE_CODE, self.session_id, turn.jsonl_prompt_id)
        row = {
            "prompt_id": prompt_id, "session_id": self.session_id, "uuid": opener.get("uuid"),
            "parent_uuid": opener.get("parentUuid"), "prompt": text,
            "timestamp": _ist(opener.get("timestamp")) or get_now_ist_iso(),
            "entrypoint": opener.get("entrypoint"), "client_version": opener.get("version"),
            "git_branch": resolve_git_branch(opener.get("cwd") or self.cwd, opener.get("gitBranch")),
            "mode": opener.get("permissionMode"), "jsonl_prompt_id": turn.jsonl_prompt_id,
            "input_kind": turn.kind, "command_name": turn.command_name, "link_method": "created_from_transcript",
        }
        if not w.insert_prompt(self.cur, row):
            exists = self.cur.execute("SELECT 1 FROM USER_PROMPT WHERE prompt_id = ?", (prompt_id,)).fetchone()
            return prompt_id if exists else None
        self.result.prompts_created += 1
        return prompt_id

    def row_of(self, pid: Optional[str]) -> Optional[str]:
        """The prompt row the work of a turn belongs to (its tools, messages, agent runs): the
        turn's own row, read now or earlier. None for copied history or a turn with no row
        (rule 3), except a system turn with SYSTEM_TURN_ROWS off, whose work goes to
        system_turn_fallback(). A turn's reply and outcome only ever use its own row."""
        if not pid or pid in self.history:
            return None
        if pid not in self.rows:
            self.rows[pid] = w.find_prompt_row(self.cur, self.session_id, pid)
        row = self.rows[pid]
        if row is None and not kinds.SYSTEM_TURN_ROWS:
            if pid not in self.fallback:
                self.fallback[pid] = self.system_turn_fallback(pid)
            row = self.fallback[pid]
        return row

    def work_row(self, agent_id: Optional[str], pid: Optional[str]) -> Optional[str]:
        """The prompt row a message or tool call belongs to. An agent's records can carry the
        prompt id of whatever the main conversation did next (a built-in command, a later
        prompt), which may have no row; such work belongs to the prompt of the call that
        launched the agent (an exact link, not a guess)."""
        row = self.row_of(pid)
        if row is None and agent_id and pid not in self.history:
            row = self.launch_row(agent_id)
        if row:
            self.touched_rows.add(row)
        return row

    def launch_row(self, agent_id: str, seen: Optional[Set[str]] = None) -> Optional[str]:
        """The prompt row of the call that launched the agent. A nested agent's launching call
        is another agent's call, resolved the same way (the chain ends at the main
        conversation). A call outside this read is looked up in TOOL."""
        if agent_id in self.launch_rows:
            return self.launch_rows[agent_id]
        seen = (seen or set()) | {agent_id}
        agent = self.model.agents.get(agent_id)
        parent = agent.parent_tool_use_id if agent is not None else None
        row = None
        if parent:
            call = self.model.tools.get(parent)
            if call is not None:
                row = self.row_of(call.jsonl_prompt_id)
                if row is None and call.agent_id and call.agent_id not in seen:
                    row = self.launch_row(call.agent_id, seen)
            if row is None:
                found = self.cur.execute("SELECT prompt_id FROM TOOL WHERE tool_id = ?", (parent,)).fetchone()
                row = found[0] if found else None
        self.launch_rows[agent_id] = row
        return row

    def system_turn_fallback(self, pid: str) -> Optional[str]:
        """With SYSTEM_TURN_ROWS off: a turn Claude Code started itself belongs to the prompt
        that launched the reporting work, else to the session's prompt at that time."""
        turn = self.model.turns.get(pid)
        if turn is None or turn.kind not in kinds.SYSTEM_OPENER_KINDS:
            return None
        if turn.launch_tool_use_id:
            found = self.cur.execute("SELECT prompt_id FROM TOOL WHERE tool_id = ?",
                                     (turn.launch_tool_use_id,)).fetchone()
            if found:
                return found[0]
        from src.core.prompt_match import prompt_at
        at = prompt_at(self.cur, self.session_id, turn.timestamp)
        return at[0] if at else None

    # -- the rest -----------------------------------------------------------------------
    def write_messages(self) -> None:
        for msg in self.model.messages.values():
            if msg.jsonl_prompt_id in self.history or self.old_record(msg.jsonl_prompt_id, msg.timestamp):
                continue
            row = self.work_row(msg.agent_id, msg.jsonl_prompt_id)
            if msg.counts_usage:
                w.upsert_model_request(self.cur, {
                    "message_id": msg.message_id, "request_id": msg.request_id, "session_id": self.session_id,
                    "prompt_id": row, "jsonl_prompt_id": msg.jsonl_prompt_id, "agent_id": msg.agent_id,
                    "query_source": msg.query_source, "model": msg.model, "requested_model": msg.requested_model,
                    "effort": msg.effort, "stop_reason": msg.stop_reason,
                    "tool_use_count": len(msg.tool_use_ids), "timestamp": _ist(msg.timestamp),
                    "reasoning_tokens": msg.reasoning_tokens(), **msg.tokens()})
                self.result.requests += 1
            if msg.role:
                w.upsert_assistant_message(self.cur, {
                    "message_id": msg.message_id, "session_id": self.session_id, "prompt_id": row,
                    "jsonl_prompt_id": msg.jsonl_prompt_id, "agent_id": msg.agent_id, "seq": msg.seq,
                    "role": msg.role, "text": msg.text, "has_tool_use": 1 if msg.tool_use_ids else 0,
                    "stop_reason": msg.stop_reason, "model": msg.model, "timestamp": _ist(msg.timestamp)})
                self.result.messages += 1
            if msg.has_thinking and row:
                w.upsert_thinking(self.cur, {
                    "thinking_id": f"{msg.message_id}_thinking", "prompt_id": row, "uuid": msg.uuid,
                    "parent_uuid": msg.parent_uuid,
                    "content": "\n\n".join(msg.thinking_texts) if msg.thinking_texts else None,
                    "signature": "", "timestamp": _ist(msg.timestamp) or get_now_ist_iso(),
                    "duration_ms": msg.thinking_duration_ms})

    def write_responses(self) -> None:
        for turn in self.model.turns_in_order():
            final = turn.final
            row = self.rows.get(turn.jsonl_prompt_id)
            if turn.final_pending and row is not None:
                self.result.held.add(turn.jsonl_prompt_id)    # read again: its reply is still to come
            if final is None or row is None or not turn.closed:
                continue
            try:
                reply = {"message_id": final.message_id, "prompt_id": row, "uuid": final.uuid,
                         "parent_uuid": final.parent_uuid, "response_text": final.text, "model": final.model,
                         "timestamp": _ist(final.timestamp) or get_now_ist_iso()}
                if w.insert_response_once(self.cur, reply) or (
                        turn.jsonl_prompt_id in self.replace_finals and w.replace_response(self.cur, reply)):
                    self.result.responses += 1
                    self.result.new_finals[turn.jsonl_prompt_id] = (row, final.text)
            except Exception as e:   # one turn's reply must not cost the rest
                logger.warning(f"Could not store the reply of turn {turn.jsonl_prompt_id}: {e}")
                self.result.held.add(turn.jsonl_prompt_id)

    def write_tools(self) -> None:
        for tool in sorted(self.model.tools.values(), key=lambda t: t.agent_id is not None):
            if tool.jsonl_prompt_id in self.history or self.old_record(tool.jsonl_prompt_id, tool.started_at):
                continue
            if tool.status is None and not tool.has_result:
                continue   # still running: a later read stores it
            row = self.work_row(tool.agent_id, tool.jsonl_prompt_id)
            if row is None:
                self.result.unlinked_tools += 1
                continue
            output = {"result": tool.result_text, "is_error": tool.is_error} if tool.has_result else None
            inserted = w.upsert_tool(self.cur, {
                "tool_id": tool.tool_use_id, "prompt_id": row, "uuid": tool.uuid, "parent_uuid": tool.parent_uuid,
                "tool_name": tool.name, "model": tool.model, "input_json": _tool_json(tool.input),
                "output_json": _tool_json(output) if output is not None else None,
                "timestamp": _ist(tool.started_at) or get_now_ist_iso(), "duration_ms": tool.duration_ms,
                "agent_id": tool.agent_id, "status": tool.status, "denial_kind": tool.denial_kind})
            if inserted:
                self.result.tools_new += 1
            else:
                self.result.tools_updated += 1
            # Every observation call this read sees, new or not: each is saved once by its
            # tool_use_id, so one whose save failed earlier is saved now.
            if tool.name == MCP_OBS_TOOL and tool.agent_id is None and tool.has_result:
                self.new_obs.append((tool, row))
            msg = self.model.messages.get(tool.message_id)
            tokens = msg.tokens() if (msg is not None and tool.first_in_message and msg.counts_usage) else {}
            w.upsert_tool_tokens(self.cur, tool.tool_use_id, tool.message_id, tokens)

    def write_io_tokens(self) -> None:
        for turn in self.model.turns.values():
            row = self.rows.get(turn.jsonl_prompt_id)
            if row:
                self.touched_rows.add(row)
        for row in self.touched_rows:
            w.refresh_io_tokens(self.cur, row)

    def write_agents(self) -> None:
        for agent in self.model.agents.values():
            if not agent.runs:
                continue
            runs = sorted(agent.runs.values(), key=lambda r: r.order)
            if all(r.jsonl_prompt_id in self.history or self.old_record(r.jsonl_prompt_id, r.started_at)
                   for r in runs):
                continue
            meta = agent.meta or {}
            launch = self.model.tools.get(agent.parent_tool_use_id or "")
            launch_input = launch.input if launch is not None and isinstance(launch.input, dict) else {}
            reported = agent.reported if isinstance(agent.reported, dict) else {}
            latest = runs[-1]
            shape = meta.get("requestShape") or ("background" if launch_input.get("run_in_background") else None)
            # The instructions it was started with: the launching call's input, else the copy in
            # the call's result (when the launching call is outside this read).
            prompt = next((p for p in (launch_input.get("prompt"), reported.get("prompt"))
                           if isinstance(p, str) and p.strip()), None)
            w.upsert_agent(self.cur, {
                "agent_id": agent.agent_id, "session_id": self.session_id,
                "agent_type": meta.get("agentType") or launch_input.get("subagent_type"),
                "is_built_in": None if meta.get("isBuiltIn") is None else int(bool(meta.get("isBuiltIn"))),
                "description": meta.get("description") or launch_input.get("description"),
                "parent_tool_use_id": agent.parent_tool_use_id, "parent_agent_id": meta.get("parentAgentId"),
                "spawn_depth": meta.get("spawnDepth"), "launch_prompt_id": self.row_of(runs[0].jsonl_prompt_id),
                "launch_jsonl_prompt_id": runs[0].jsonl_prompt_id, "request_shape": shape,
                "is_fork": None if meta.get("isFork") is None else int(bool(meta.get("isFork"))),
                "workflow_id": agent.workflow_id, "workflow_phase": meta.get("workflowPhase"),
                "requested_model": launch_input.get("model") or meta.get("model"),
                "model": reported.get("resolvedModel") or agent.model, "status": latest.status,
                "reported_total_tokens": reported.get("totalTokens"),
                "reported_duration_ms": reported.get("totalDurationMs"),
                "reported_tool_count": reported.get("totalToolUseCount"),
                "started_at": _ist(runs[0].started_at),
                "ended_at": _ist(latest.ended_at) if latest.status in ("completed", "interrupted") else None,
                "link_method": agent.link_method, "prompt": prompt})
            for run in runs:
                if run.jsonl_prompt_id in self.history or self.old_record(run.jsonl_prompt_id, run.started_at):
                    continue
                msgs = [self.model.messages[m] for m in run.message_ids if m in self.model.messages]
                used = [m.tokens() for m in msgs if m.counts_usage]
                reasoning = [r for r in (m.reasoning_tokens() for m in msgs if m.counts_usage) if r is not None]
                w.upsert_agent_run(self.cur, {
                    "agent_id": agent.agent_id, "jsonl_prompt_id": run.jsonl_prompt_id,
                    "session_id": self.session_id, "prompt_id": self.work_row(agent.agent_id, run.jsonl_prompt_id),
                    "run_index": run.order, "status": run.status, "started_at": _ist(run.started_at),
                    "ended_at": _ist(run.ended_at), "tool_count": len(run.tool_use_ids),
                    "request_count": len(used),
                    "input_tokens": sum(u["input_tokens"] for u in used),
                    "output_tokens": sum(u["output_tokens"] for u in used),
                    "cache_read_tokens": sum(u["cache_read_tokens"] for u in used),
                    "cache_creation_tokens": sum(u["cache_creation_tokens"] for u in used),
                    "reasoning_tokens": sum(reasoning) if reasoning else None,
                    "final_text": run.final_text or None})
            self.result.agents += 1

    def write_inputs_events_hooks(self) -> None:
        for inp in self.model.inputs.values():
            if inp.jsonl_prompt_id in self.history or self.old_record(inp.jsonl_prompt_id, inp.timestamp):
                continue
            w.upsert_turn_input(self.cur, {
                "input_id": inp.input_id, "session_id": self.session_id, "prompt_id": self.row_of(inp.jsonl_prompt_id),
                "jsonl_prompt_id": inp.jsonl_prompt_id, "input_kind": inp.kind, "text": inp.text,
                "text_hash": inp.text_hash, "delivery_id": inp.delivery_id, "source": "transcript",
                "timestamp": _ist(inp.timestamp)})
            self.result.inputs += 1
        for ev in self.model.events.values():
            if ev.jsonl_prompt_id in self.history or self.before_start(ev.timestamp):
                continue
            w.insert_session_event(self.cur, {
                "event_id": ev.event_id, "session_id": self.session_id, "event_type": ev.event_type,
                "name": ev.name, "jsonl_prompt_id": ev.jsonl_prompt_id, "details": ev.details,
                "timestamp": _ist(ev.timestamp)})
            self.result.events += 1
        now = get_now_ist_iso()
        for cost in self.model.costs.values():
            start = cost.get("process_start")
            if self.before_start(to_ist(start) if start else None):   # a process that ran before capture_since
                continue
            w.upsert_session_cost(self.cur, {
                "session_id": self.session_id, "process_started_at": to_ist(start) if start else "unknown",
                "updated_at": now, **cost})
            self.result.costs += 1
        for run in self.model.hook_runs.values():
            if self.before_start(run.timestamp):
                continue
            w.insert_hook_run(self.cur, {
                "run_id": run.run_id, "session_id": self.session_id, "hook_event": run.hook_event,
                "hook_command": run.hook_command, "outcome": run.outcome, "duration_ms": run.duration_ms,
                "timestamp": _ist(run.timestamp)})
            self.result.hook_runs += 1

    def write_outcomes_and_titles(self) -> None:
        for turn in self.model.turns.values():
            row = self.rows.get(turn.jsonl_prompt_id)
            outcome = turn.outcome()
            if row and outcome:
                w.set_prompt_outcome(self.cur, row, outcome, "transcript", turn.interrupt_reason,
                                     legacy_status=turn.interrupt_reason)
        if self.model.ai_title or self.model.custom_title:
            ai, custom = self.model.ai_title, self.model.custom_title
            self.cur.execute("UPDATE SESSION SET ai_title = COALESCE(?, ai_title), "
                             "custom_title = COALESCE(?, custom_title) WHERE session_id = ? "
                             "AND ((? IS NOT NULL AND ? IS NOT ai_title) OR (? IS NOT NULL AND ? IS NOT custom_title))",
                             (ai, custom, self.session_id, ai, ai, custom, custom))

    def note_record_fields(self) -> None:
        """A fingerprint of the field names each transcript record type carried in this read
        (src/common/hook_payload_log.py): a field Claude Code starts writing is logged once."""
        try:
            from src.common.hook_payload_log import note_fields
            from src.integrations.claude.hook_payloads import TRANSCRIPT_SOURCE
            for record_type, names in self.model.record_types.items():
                note_fields(self.cur, TRANSCRIPT_SOURCE, record_type, names, self.model.client_version)
        except Exception as e:
            logger.debug(f"Transcript field fingerprints not kept: {e}")

    def save_observations(self) -> None:
        if not self.new_obs:
            return
        from src.common.obs_salvage import salvage_obs_args
        from src.observations.writer import save_observation, was_rejected
        for tool, row in self.new_obs:
            try:
                data = tool.input if isinstance(tool.input, dict) else json.loads(tool.input or "{}")
                data, _ = salvage_obs_args(data)
                if not data.get("title"):
                    continue
                if was_rejected({"output_json": json.dumps({"result": tool.result_text,
                                                            "is_error": tool.is_error})}):
                    logger.info(f"OBS_REJECTED skipped a draft the MCP server refused: "
                                f"{str(data.get('title', ''))[:60]!r}")
                    continue
                if save_observation(session_id=self.session_id, prompt_id=row, obs_data=data, conn=self.conn,
                                    tool_use_id=tool.tool_use_id):
                    self.result.observations += 1
            except Exception as e:
                logger.warning(f"Could not save an observation: {e}")

    def has_activity(self) -> bool:
        """Anything to store. A session where nothing happened gets no rows (no SESSION row
        either: it is created at the first activity)."""
        m = self.model
        return bool(any(t.opener is not None for t in m.turns.values()) or m.messages or m.tools
                    or m.inputs or m.events)

    def latest_activity(self) -> Optional[str]:
        """The time of the newest turn, message or tool result this read holds, or None."""
        times = [t.timestamp for t in self.model.turns.values()]
        times += [m.timestamp for m in self.model.messages.values()]
        times += [t.ended_at for t in self.model.tools.values()]
        stamped = [(w._instant(t), t) for t in times if t]
        stamped = [pair for pair in stamped if pair[0] is not None]
        return max(stamped)[1] if stamped else None

    def session_start_time(self) -> str:
        for turn in self.model.turns_in_order():
            if turn.timestamp:
                return _ist(turn.timestamp)
        return get_now_ist_iso()

    def drop_blocked(self) -> int:
        """Remove what our own UserPromptSubmit hook stored for a prompt another hook blocked
        (the hooks run side by side, so ours cannot see the block; Claude Code's notice in the
        transcript quotes the prompt): a message sent mid-turn (its TURN_INPUT, by the id our
        hook gave it) or a whole prompt (capture_writers.drop_blocked_prompt). Returns how
        many rows were removed."""
        from src.integrations.claude.transcript_parser import turn_input_id
        removed = 0
        for blocked in self.model.blocked:
            if self.before_start(blocked.timestamp):   # rule 6: what an earlier build stored stays
                continue
            kind = kinds.classify_hook_prompt(blocked.text)
            if blocked.running_pid:
                input_kind = kinds.MID_TURN_MESSAGE if kind.kind in kinds.HUMAN_OPENER_KINDS else kind.kind
                input_id = turn_input_id(self.session_id, blocked.running_pid, input_kind, kind.text or blocked.text)
                removed += self.cur.execute("DELETE FROM TURN_INPUT WHERE input_id = ? AND source = 'hook'",
                                            (input_id,)).rowcount
            removed += w.drop_blocked_prompt(self.cur, self.session_id, fix_text(kind.text), blocked.timestamp,
                                             running_turn=blocked.running_pid)
        if removed:
            logger.info(f"Removed {removed} row(s) stored for a prompt another hook blocked")
        return removed

    def run(self) -> IngestResult:
        if self.capture_since is not None and self.before_start(self.latest_activity()):
            # Rule 6: everything this read holds is older than capture_since: nothing to write.
            self.result.before_start_turns = len(self.model.turns)
            return self.result
        self.mark_before_start()
        removed = self.drop_blocked()
        if not self.has_activity():
            if removed:
                self.conn.commit()
            return self.result
        cwd = self.cwd or self.opener_cwd()
        from src.common.prompt_identity import CLAUDE_CODE
        from src.integrations.claude.extractor import extract_project_info
        w.ensure_session(self.cur, self.session_id, cwd, self.transcript_path, self.session_start_time(),
                         client=CLAUDE_CODE, project=extract_project_info(cwd or ""),
                         activity_at=self.latest_activity())
        for turn in self.model.turns_in_order():
            self.bind_turn(turn)
        self.write_messages()
        self.write_responses()
        self.write_tools()
        self.write_io_tokens()
        self.write_agents()
        self.write_inputs_events_hooks()
        self.write_outcomes_and_titles()
        self.note_record_fields()
        self.conn.commit()
        self.save_observations()
        return self.result


def ingest_session(model: SessionModel, session_id: str, conn, cwd: Optional[str] = None,
                   transcript_path: Optional[str] = None, replace_finals: Iterable[str] = ()) -> IngestResult:
    """Write one read of a transcript. Repeating it with the same or a longer read changes
    nothing that was right and adds what was missing. replace_finals: the turns whose reply
    this read's hook named (a Stop): a stored reply that differs is replaced (the turn went
    on after an earlier Stop). Raises on a database error after rolling back (the caller
    keeps its transcript position, so the read is retried)."""
    job = _Ingest(model, session_id, conn, cwd, transcript_path, replace_finals)
    try:
        return job.run()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise


def resolve_transcript_path(session_id: str, payload_path: Optional[str], cwd: Optional[str],
                            conn=None) -> Optional[Path]:
    """The session's transcript: the path the hook payload names (exact, wherever Claude has
    cd'd to), else the absolute path stored on SESSION, else the path rebuilt from cwd
    (older clients). None when no candidate exists."""
    if payload_path and os.path.isfile(payload_path):
        return Path(payload_path)
    try:
        from src.db.manager import get_db_connection
        row = (conn or get_db_connection()).execute(
            "SELECT transcript_path FROM SESSION WHERE session_id = ?", (session_id,)).fetchone()
        stored = row[0] if row else None
        if stored and os.path.isabs(stored) and os.path.isfile(stored):
            return Path(stored)
    except Exception as e:
        logger.debug(f"stored transcript path unavailable: {e}")
    if cwd:
        from src.integrations.claude.reader import get_claude_dir, normalize_project_name
        rebuilt = get_claude_dir() / "projects" / normalize_project_name(cwd) / f"{session_id}.jsonl"
        if rebuilt.is_file():
            return rebuilt
    return None


def ingest_transcript(path, session_id: str, reader: str, *, cwd: Optional[str] = None,
                      ended_prompt_ids: Iterable[str] = (), final_text_hints: Optional[Dict[str, str]] = None,
                      latest_turn_ended: bool = False, full: bool = False, conn=None) -> IngestResult:
    """Read the transcript, parse it and store it.

    reader: "stop" (the Stop and Interrupt hooks: the main file and every changed subagent
    file, workflow agents included) or "recovery" (the next prompt's pass: the main file).
    latest_turn_ended: the hook says the latest turn is over but names none (a Stop of a
    client before 2.1.196).
    full: read everything from the start without touching the saved positions (SessionEnd's
    once-per-session safety net). Raises what the read or the write raises; the position is
    then not saved, so the same read happens again next time."""
    from src.db.manager import get_db_connection
    from src.integrations.claude.transcript_parser import parse_session
    from src.integrations.claude.transcript_window import read_window
    conn = conn or get_db_connection()
    if full:
        # A private in-memory state: the read starts at 0 and saves nothing.
        window = read_window(path, "stop", conn=sqlite3.connect(":memory:"), include_workflow_agents=True)
    else:
        window = read_window(path, reader, conn=conn, include_workflow_agents=True)
    from src.common.agent_facts import hook_ended_runs
    # A turn whose reply is stored is over and keeps that reply on every later read (a read
    # without the Stop hook's text must not pick another one); this hook's own text wins.
    stored_finals = w.stored_final_texts(conn.cursor(), session_id)
    hook_finals = dict(final_text_hints or {})
    model = parse_session(window.events, session_id, agent_meta=window.agent_meta,
                          ended_prompt_ids=set(ended_prompt_ids) | set(stored_finals),
                          final_text_hints={**stored_finals, **hook_finals},
                          latest_turn_ended=latest_turn_ended,
                          agent_stops=hook_ended_runs(conn.cursor(), session_id))
    if model.skipped_records or model.unexpected_fields:
        # A Claude Code format change: the rest of the session is stored; this says what to adapt.
        logger.warning(f"Transcript {Path(path).name}: {model.skipped_records} record(s) skipped, "
                       f"fields of an unexpected type (read as missing): {model.unexpected_fields}")
    result = ingest_session(model, session_id, conn, cwd=cwd, transcript_path=str(path),
                            replace_finals=set(hook_finals))
    result.read = window.describe()
    if not full:
        for pid in result.held:
            window.hold(pid)
        window.commit(conn)
    return result


def mark_turn_outcome(session_id: str, jsonl_prompt_id: str, outcome: str, reason: Optional[str] = None,
                      conn=None) -> bool:
    """A hook's word on how a turn ended (Stop: completed; Interrupt: interrupted), on the
    turn's prompt row. False when the row does not exist (yet)."""
    from src.db.manager import get_db_connection
    conn = conn or get_db_connection()
    cur = conn.cursor()
    row = w.find_prompt_row(cur, session_id, jsonl_prompt_id)
    if row is None:
        return False
    legacy = None
    if outcome == "interrupted":
        legacy = "tool_use" if reason == "permission_denied" else "request"
    done = w.set_prompt_outcome(cur, row, outcome, "hook", reason, legacy_status=legacy)
    conn.commit()
    return done
