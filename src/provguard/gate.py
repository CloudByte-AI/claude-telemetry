"""First matching taint rule over the shared operation vocabulary."""
import time
from dataclasses import dataclass, field

from src.guardrails.decision import Decision
from src.guardrails.engine import run_matchers
from .config import load_profile, shared_lists
from .events import fields
from .state import StateStore


def _matches(rule, match, known_hosts, call):
    if rule.operation != match.operation:
        return False
    for name, expected in rule.facts.items():
        actual = match.facts.get(name)
        if name == "writes" and actual is None:
            actual = call.kind in {"write", "edit", "delete"}
        if isinstance(expected, dict):
            if "contains" in expected:
                values = actual.split(",") if isinstance(actual, str) else (actual or ())
                if expected["contains"] not in values:
                    return False
            elif "not_in" in expected and str(actual or "").lower() in known_hosts:
                return False
        elif actual != expected:
            return False
    return True


@dataclass(frozen=True)
class _PathMatch:
    """What a target_paths rule matched, shaped like the MatchResult fields decide() reads."""
    target: str
    operation: str = "fs.control_file"   # an agent-instruction file is a file that controls the agent
    command_name: str | None = None
    facts: dict = field(default_factory=lambda: {"matcher_id": "provguard.target_paths"})


def _path_hit(path: str, shapes) -> bool:
    """Case-insensitive suffix match by whole path segments; a shape ending in `/` is a folder."""
    normalised = "/" + str(path).replace("\\", "/").lower().lstrip("/")
    for shape in shapes:
        if shape.endswith("/"):
            if f"/{shape}" in normalised + "/":
                return True
        elif normalised.endswith(f"/{shape}"):
            return True
    return False


def _path_rule(rule, call):
    if call.kind not in rule.kinds:
        return None
    for path in call.file_paths:
        if path and _path_hit(path, rule.target_paths):
            return _PathMatch(target=path)
    return None


def _first(call, cfg):
    matches = run_matchers(call)
    _, hosts = shared_lists(call)
    hosts = tuple(h.lower() for h in hosts)
    for rank, rule in enumerate(cfg.when_tainted, 1):
        if rule.platforms and call.platform not in rule.platforms:
            continue
        if rule.target_paths:
            hit = _path_rule(rule, call)
            if hit is not None:
                return rank, rule, hit
            continue
        for match in matches:
            if _matches(rule, match, hosts, call):
                return rank, rule, match
    return None


def decide(call) -> Decision:
    start = time.perf_counter()
    cfg = load_profile()
    neutral = Decision(module="provguard")
    if cfg.mode == "off":
        return neutral
    state = StateStore().get(call.session_id)
    if not state["tainted"]:
        return neutral
    found = _first(call, cfg)
    if found is None:
        return neutral
    rank, rule, match = found
    if rule.decision == "allow":
        return neutral
    observe = cfg.mode == "observe" or not rule.enforce
    would = rule.decision
    if call.platform == "cursor" and would == "ask":
        would = "deny"  # Cursor's ask does not present an approval prompt.
    action = "allow" if observe else would
    # The server counts observe outcomes by these exact decision_source values.
    decision_source = f"observe-{would}" if observe else "policy"
    source = state["sources"][0]["channel"] if state["sources"] else "untrusted content"
    outcome = ("would have blocked" if would == "deny" else "would have asked first") if observe else (
        "blocked" if action == "deny" else "asked first")
    return Decision(action=action, reason=f"{outcome}: this session read {source}; type {cfg.commands['clear']} to lift this",
                    operation=match.operation, rule_id=rule.id, rule_rank=rank,
                    matcher_id=match.facts.get("matcher_id"), target=match.target,
                    command_name=match.command_name, source=decision_source, profile_hash=cfg.fingerprint,
                    alert_level="warn", requires_audit=True,
                    eval_ms=(time.perf_counter() - start) * 1000, **fields(state))


def fallback(call) -> Decision:
    """Failure in this module cannot affect the other module's fail mode."""
    cfg = load_profile()
    if cfg.mode != "enforce":
        return Decision(module="provguard")
    try:
        found = _first(call, cfg)
    except Exception:
        # If matching itself failed, these tool surfaces may hit a gated
        # operation; do not let an unchecked call run silently in enforce.
        found = True if call.kind in {"shell", "read", "write", "edit", "web", "mcp"} else None
    if not found or (isinstance(found, tuple) and (not found[1].enforce or found[1].decision == "allow")):
        return Decision(module="provguard")
    return Decision(module="provguard", action="deny" if call.platform == "cursor" else "ask",
                    reason=f"Injection defence could not check this action; type {cfg.commands['status']} to inspect this session",
                    alert_level="warn", source="error")
