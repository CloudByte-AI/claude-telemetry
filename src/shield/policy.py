"""The shield policy on this machine: ~/.cloudbyte/shield/policy.json.

Written by whoever manages the machine (an organisation's sync agent, or the
developer by hand). With no file the shield is off and costs one stat() per
tool call. A file that does not parse, or names a newer schema, also leaves
the shield off, with a warning in the log: a bad policy must never break a
tool call.

{
  "schema_version": 1,
  "revision": "12",                       optional, shown on events
  "mode": "observe" | "enforce" | "off",
  "judge": {"enabled": false, "url": "https://…/judge", "timeout_s": 4},
  "actions": {"severe": "withhold", "injection": "remove", "uncertain": "warn"},
  "exempt_paths": ["**/tests/fixtures/**"],
  "blocked_sources": ["mcp:some-server", "web:evil.example"],
  "max_scan_bytes": 400000,
  "instruction_files": true,
  "escalate_on_injection": true,          with provguard: a finding in outside content hardens the taint
  "relax_when_clean": true                with provguard: clean reads ease web search and runs
}

The last two tune provguard (src/provguard/link.py), not the shield itself.
They live here because provguard's profile rejects keys it does not know.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

SCHEMA_VERSION = 1
KILL_SWITCH_ENV = "CLOUDBYTE_SHIELD_DISABLED"
_TRUTHY = {"1", "true", "yes", "on"}

MODES = ("off", "observe", "enforce")
ACTIONS = {
    "severe": ("withhold", "remove", "warn"),
    "injection": ("remove", "withhold", "warn"),
    "uncertain": ("warn", "remove", "none"),
}
DEFAULT_ACTIONS = {"severe": "withhold", "injection": "remove", "uncertain": "warn"}

logger = logging.getLogger(__name__)


def policy_path() -> Path:
    override = os.environ.get("CLOUDBYTE_SHIELD_POLICY")
    if override:
        return Path(override)
    return Path(os.path.expanduser("~")) / ".cloudbyte" / "shield" / "policy.json"


@dataclass(frozen=True)
class Policy:
    mode: str = "observe"
    revision: str | None = None
    judge_enabled: bool = False
    judge_url: str | None = None
    judge_timeout_s: float = 4.0
    actions: dict = field(default_factory=lambda: dict(DEFAULT_ACTIONS))
    exempt_paths: tuple[str, ...] = ()
    blocked_sources: tuple[str, ...] = ()
    max_scan_bytes: int = 400_000
    instruction_files: bool = True
    escalate_on_injection: bool = True
    relax_when_clean: bool = True
    fingerprint: str = ""

    @property
    def enforcing(self) -> bool:
        return self.mode == "enforce"

    def exempt(self, path: str | None) -> bool:
        if not path or not self.exempt_paths:
            return False
        norm = path.replace("\\", "/")
        return any(fnmatch.fnmatch(norm, g) or fnmatch.fnmatch(norm.lower(), g.lower()) for g in self.exempt_paths)

    def blocked(self, source: str | None) -> bool:
        """A blocked source matches exactly, or as a domain suffix for web sources (`web:evil.example`
        blocks `web:docs.evil.example`)."""
        if not source:
            return False
        for b in self.blocked_sources:
            if source == b:
                return True
            if b.startswith("web:") and source.startswith("web:") and source.endswith("." + b[4:]):
                return True
        return False


def _strings(value, limit: int, what: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError(f"{what} must be a list of at most {limit} entries")
    out = []
    for v in value:
        if not isinstance(v, str) or not v.strip() or len(v) > 300:
            raise ValueError(f"{what} entries must be non-empty text of at most 300 characters")
        out.append(v.strip())
    return tuple(dict.fromkeys(out))


def parse(raw: dict) -> Policy:
    """A Policy from the file's JSON object. Raises ValueError on anything it does not understand."""
    if not isinstance(raw, dict):
        raise ValueError("policy must be a JSON object")
    version = raw.get("schema_version", SCHEMA_VERSION)
    if not isinstance(version, int) or version > SCHEMA_VERSION:
        raise ValueError(f"unsupported schema_version {version!r}")
    mode = raw.get("mode", "observe")
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    judge = raw.get("judge") or {}
    if not isinstance(judge, dict):
        raise ValueError("judge must be an object")
    url = judge.get("url")
    if url is not None and (not isinstance(url, str) or not url.startswith(("https://", "http://"))):
        raise ValueError("judge.url must be an http(s) URL")
    timeout = judge.get("timeout_s", 4)
    if not isinstance(timeout, (int, float)) or not 0.5 <= timeout <= 8:
        raise ValueError("judge.timeout_s must be between 0.5 and 8 seconds")
    actions = dict(DEFAULT_ACTIONS)
    given = raw.get("actions") or {}
    if not isinstance(given, dict):
        raise ValueError("actions must be an object")
    for level, action in given.items():
        if level not in ACTIONS or action not in ACTIONS[level]:
            raise ValueError(f"actions.{level} must be one of {', '.join(ACTIONS.get(level, ()))}")
        actions[level] = action
    size = raw.get("max_scan_bytes", 400_000)
    if not isinstance(size, int) or not 10_000 <= size <= 2_000_000:
        raise ValueError("max_scan_bytes must be between 10000 and 2000000")
    revision = raw.get("revision")
    canonical = json.dumps(raw, sort_keys=True, default=str)
    return Policy(
        mode=mode,
        revision=str(revision)[:40] if revision is not None else None,
        judge_enabled=bool(judge.get("enabled")) and bool(url),
        judge_url=url,
        judge_timeout_s=float(timeout),
        actions=actions,
        exempt_paths=_strings(raw.get("exempt_paths"), 100, "exempt_paths"),
        blocked_sources=_strings(raw.get("blocked_sources"), 200, "blocked_sources"),
        max_scan_bytes=size,
        instruction_files=bool(raw.get("instruction_files", True)),
        escalate_on_injection=bool(raw.get("escalate_on_injection", True)),
        relax_when_clean=bool(raw.get("relax_when_clean", True)),
        fingerprint=hashlib.sha256(canonical.encode()).hexdigest()[:16],
    )


def load() -> Policy | None:
    """The active policy, or None when the shield is off on this machine. Never raises."""
    if os.environ.get(KILL_SWITCH_ENV, "").strip().lower() in _TRUTHY:
        return None
    path = policy_path()
    try:
        if not path.is_file():
            return None
        policy = parse(json.loads(path.read_text(encoding="utf-8-sig")))
    except (OSError, ValueError) as exc:
        logger.warning("injection shield policy %s not loaded: %s", path, exc)
        return None
    return None if policy.mode == "off" else policy
