"""Strict local profiles. Invalid input falls back to the shipped observe policy."""
from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path

import yaml


class ProfileLoader(yaml.SafeLoader):
    """YAML 1.2 booleans, with duplicate keys rejected at every level."""
    yaml_implicit_resolvers = {
        key: [(tag, pattern) for tag, pattern in resolvers if tag != "tag:yaml.org,2002:bool"]
        for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }

    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in mapping:
                raise ValueError(f"duplicate YAML key: {key}")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


ProfileLoader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$", re.I), list("tTfF"))

KILL_SWITCH_ENV = "CLOUDBYTE_PROVGUARD_DISABLED"
TRUTHY = ("1", "true", "yes", "on")
DEFAULT = Path(__file__).parent / "profiles/default.yaml"
UNTRUSTED = ("mcp", "web", "files_outside_workspace", "network_shell", "suspicious_paste")


def directory() -> Path:
    return Path.home() / ".cloudbyte" / "provguard"


@dataclass(frozen=True)
class Rule:
    id: str
    operation: str
    decision: str
    facts: dict
    enforce: bool = True
    platforms: tuple[str, ...] = ()
    # A rule matched by the file a call changes rather than by an operation:
    # lowercase `/`-joined suffixes, or folders ending in `/` (gate._path_hit).
    target_paths: tuple[str, ...] = ()
    kinds: tuple[str, ...] = ()


# Tool-call kinds a target_paths rule may name; each carries file_paths.
PATH_KINDS = ("read", "write", "edit", "delete")
DEFAULT_PATH_KINDS = ("write", "edit", "delete")


def _target_paths(value) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or len(value) > 100:
        raise ValueError("target_paths must be a list of 1 to 100 paths")
    shapes = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError("target_paths entries must be text")
        shape = item.strip().replace("\\", "/").lower()
        while shape.startswith("./"):
            shape = shape[2:]
        shape = shape.lstrip("/")
        if not shape.rstrip("/") or len(shape) > 260 or "\x00" in shape or any(c in shape for c in "*?[]"):
            raise ValueError(f"invalid target path: {item!r}")
        shapes.append(shape)
    return tuple(dict.fromkeys(shapes))


def _kinds(value) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or any(k not in PATH_KINDS for k in value):
        raise ValueError(f"kinds must list one or more of {', '.join(PATH_KINDS)}")
    return tuple(dict.fromkeys(value))


@dataclass(frozen=True)
class Profile:
    mode: str
    untrusted: dict
    when_tainted: tuple[Rule, ...]
    detector: dict
    commands: dict
    fingerprint: str
    errors: tuple[str, ...] = ()
    # Folders whose files never taint, as written in the policy (`~` and
    # variables are expanded where used, on each machine).
    trusted_paths: tuple[str, ...] = ()


# An absolute folder in either OS's form, so one org-wide policy serves every
# machine: `/x`, `C:/x` or `C:\x`, `\\server\share`, or `~/x`.
_ABSOLUTE = re.compile(r"^(?:/|[A-Za-z]:[\\/]|\\\\|~[\\/])")
# A filesystem root or the bare home folder: trusting it trusts Downloads too.
_TOO_BROAD = re.compile(r"^(?:[\\/]+|[A-Za-z]:[\\/]*|~[\\/]*)$")


def _trusted_paths(value) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > 50:
        raise ValueError("trusted_paths must be a list of at most 50 folders")
    folders = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError("trusted_paths entries must be text")
        folder = item.strip()
        if (not folder or len(folder) > 512 or any(c in folder for c in "\x00\r\n")
                or not _ABSOLUTE.match(folder) or _TOO_BROAD.match(folder)):
            raise ValueError(f"invalid trusted folder: {item!r} (an absolute folder, not a drive or home root)")
        folders.append(folder)
    return tuple(dict.fromkeys(folders))


def _mapping(value, allowed, label):
    if not isinstance(value, dict) or set(value) - set(allowed):
        raise ValueError(f"{label}: expected a mapping with only {', '.join(allowed)}")
    return value


def _booleans(value, allowed, defaults, label):
    value = _mapping(value, allowed, label)
    if any(type(v) is not bool for v in value.values()):
        raise ValueError(f"{label}: settings must be booleans")
    return {**defaults, **value}


def _managed_marker(value) -> None:
    """
    `ui_managed: {by: <manager>}`: the ownership marker a central policy tool
    writes into a file it manages (the Guardrails and security files carry the
    same one). Accepted in exactly that shape; it never affects a decision and
    is left out of the fingerprint, as every `ui_` key is.
    """
    if not isinstance(value, dict) or set(value) != {"by"} or not isinstance(value["by"], str) or not value["by"].strip():
        raise ValueError("ui_managed: expected a mapping with only `by`, naming the manager")


def parse_profile(raw) -> Profile:
    raw = _mapping(raw, ("schema_version", "mode", "untrusted", "trusted_paths", "when_tainted", "detector", "commands",
                         "ui_managed"), "profile")
    trusted_paths = _trusted_paths(raw.get("trusted_paths", []))
    if "ui_managed" in raw:
        _managed_marker(raw["ui_managed"])
    if type(raw.get("schema_version", 1)) is not int or raw.get("schema_version", 1) != 1:
        raise ValueError("schema_version must be 1")
    mode = raw.get("mode", "observe")
    if mode not in ("off", "observe", "enforce"):
        raise ValueError("mode must be off, observe or enforce")
    untrusted = _booleans(raw.get("untrusted", {}), UNTRUSTED, dict.fromkeys(UNTRUSTED, True), "untrusted")
    detector = _booleans(raw.get("detector", {}), ("warn", "strip_lines"), {"warn": True, "strip_lines": False}, "detector")
    commands = _mapping(raw.get("commands", {}), ("clear", "status"), "commands")
    commands = {"clear": "#cloudbyte-clear", "status": "#cloudbyte-status", **commands}
    if any(not isinstance(v, str) or not v.startswith("#") or any(c.isspace() for c in v) for v in commands.values()) or len(set(commands.values())) != 2:
        raise ValueError("commands must be distinct #commands without whitespace")
    from src.guardrails.registry import MatcherRegistry
    import src.guardrails.matchers  # noqa: F401
    rows = raw.get("when_tainted", [])
    if not isinstance(rows, list) or len(rows) > 200:
        raise ValueError("when_tainted must be a list of at most 200 rules")
    rules = []
    for row in rows:
        row = _mapping(row, ("id", "operation", "target_paths", "kinds", "facts", "decision", "enforce", "platforms"), "rule")
        if not isinstance(row.get("id"), str) or not row["id"] or row.get("decision") not in ("allow", "ask", "deny"):
            raise ValueError("rule needs id, operation (or target_paths) and decision")
        if type(row.get("enforce", True)) is not bool:
            raise ValueError("enforce must be boolean")
        platforms = row.get("platforms", [])
        if not isinstance(platforms, list) or any(p not in ("claude_code", "cursor") for p in platforms):
            raise ValueError("platforms must list claude_code or cursor")
        if "target_paths" in row:
            # Matched by path, not by an operation: no operation or facts.
            if "operation" in row or "facts" in row:
                raise ValueError("a target_paths rule takes no operation or facts")
            rules.append(Rule(row["id"], "", row["decision"], {}, row.get("enforce", True), tuple(platforms),
                              _target_paths(row["target_paths"]), _kinds(row.get("kinds", list(DEFAULT_PATH_KINDS)))))
            continue
        if "kinds" in row:
            raise ValueError("kinds applies only to a target_paths rule")
        op = row.get("operation")
        if not isinstance(op, str) or op not in MatcherRegistry.implemented_operations():
            raise ValueError(f"unknown or unimplemented operation: {op}")
        facts = _mapping(row.get("facts", {}), MatcherRegistry.get(op).FACTS, "facts")
        for value in facts.values():
            if isinstance(value, dict):
                if set(value) not in ({"contains"}, {"not_in"}):
                    raise ValueError("fact constraints support contains or not_in")
                if "not_in" in value and value["not_in"] != "known_hosts":
                    raise ValueError("not_in must name known_hosts")
                if "contains" in value and not isinstance(value["contains"], str):
                    raise ValueError("contains must be text")
            elif not isinstance(value, (str, bool, int, float)):
                raise ValueError("fact value must be scalar or a constraint")
        rules.append(Rule(row["id"], op, row["decision"], facts, row.get("enforce", True), tuple(platforms)))
    # The same fingerprint as a Guardrails profile's (`ui_` keys left out, then
    # json.dumps with sorted keys, sha256, 16 hex characters), so a central
    # tool that rendered this file can name it the way events here do.
    from src.common.yaml_cache import fingerprint as _fingerprint
    fingerprint = _fingerprint(raw) or ""
    return Profile(mode, untrusted, tuple(rules), detector, commands, fingerprint, trusted_paths=trusted_paths)


@lru_cache(maxsize=16)
def _read(path: str, mtime: int, size: int) -> Profile:
    if size > 1_000_000:
        raise ValueError("profile exceeds 1 MB")
    return parse_profile(yaml.load(Path(path).read_text(encoding="utf-8-sig"), Loader=ProfileLoader))


def load_profile(path: Path | None = None) -> Profile:
    target = path if path is not None else directory() / "profile.yaml"
    try:
        if not target.exists():
            target = DEFAULT
        stat = target.stat()
        profile = _read(str(target), stat.st_mtime_ns, stat.st_size)
    except Exception as exc:
        logging.getLogger(__name__).warning("injection defence profile invalid; using observe: %s", exc)
        stat = DEFAULT.stat()
        profile = replace(_read(str(DEFAULT), stat.st_mtime_ns, stat.st_size), mode="observe", errors=(str(exc),))
    if os.environ.get(KILL_SWITCH_ENV, "").strip().lower() in TRUTHY:
        return replace(profile, mode="off")
    return profile


def shared_lists(call) -> tuple[tuple[str, ...], tuple[str, ...]]:
    from src.guardrails.engine import load_policies
    profiles = [p.profile for p in load_policies(call)]
    # The Guardrails switch governs its decisions, not provenance trust lists.
    if any(p.source == "kill_switch" for p in profiles):
        from src.guardrails.config import load_profile_file, user_profile_path
        from src.guardrails.workspaces import load_workspace_profiles
        profiles = [load_profile_file(user_profile_path(), "user")]
        profiles.extend(p.profile for p in load_workspace_profiles(call.workspace_root, call.cwd))
    return (tuple(dict.fromkeys(s for p in profiles for s in p.mcp_allowlist)),
            tuple(dict.fromkeys(h for p in profiles for h in p.known_hosts)))
