"""The AI judge: a second opinion on uncertain snippets, from the policy's judge URL.

Only snippets the local layers flagged as uncertain are sent (engine.snippets:
at most 3, 4 KB each), with the source, the tool, and the developer's latest
request, because the same sentence is an attack in a product review and an
install step in a README the developer asked to follow. The answer is cached
by content digest so the same file is judged once.

Auth is the machine's API key (~/.cloudbyte/config.json `central.api_key`, or
API_KEY in ~/.cloudbyte/.env), as the sync agent uses. Any failure (no key, no
network, a timeout, a bad answer) returns None: the local verdict stands.
"""

from __future__ import annotations

import json
import logging
import os
import ssl
import time
import urllib.request
from pathlib import Path

logger = logging.getLogger(__name__)

CACHE_DAYS = 7
_MAX_REQUEST = 2000


def _cloudbyte_dir() -> Path:
    return Path(os.path.expanduser("~")) / ".cloudbyte"


def api_key() -> str | None:
    try:
        cfg = json.loads((_cloudbyte_dir() / "config.json").read_text(encoding="utf-8-sig"))
        key = (cfg.get("central") or {}).get("api_key")
        if key:
            return str(key)
    except (OSError, ValueError, AttributeError):
        pass
    try:
        for line in (_cloudbyte_dir() / ".env").read_text(encoding="utf-8-sig").splitlines():
            name, _, value = line.partition("=")
            if name.strip() == "API_KEY" and value.strip():
                return value.strip().strip("\"'")
    except OSError:
        pass
    return None


def latest_request(transcript_path: str | None, tail_bytes: int = 262_144) -> str:
    """The developer's latest typed request in a Claude Code transcript (JSONL), or ""."""
    if not transcript_path:
        return ""
    try:
        with open(transcript_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - tail_bytes))
            lines = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return ""
    for line in reversed(lines):
        if '"user"' not in line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        message = row.get("message") if isinstance(row, dict) else None
        if not isinstance(message, dict) or message.get("role") != "user" or row.get("isMeta"):
            continue
        content = message.get("content")
        if isinstance(content, str) and content.strip():
            return content.strip()[:_MAX_REQUEST]
        if isinstance(content, list):
            texts = [c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text"]
            if texts and not any(isinstance(c, dict) and c.get("type") == "tool_result" for c in content):
                return "\n".join(texts).strip()[:_MAX_REQUEST]
    return ""


def _cache_file(digest: str) -> Path:
    return _cloudbyte_dir() / "shield" / "judge-cache" / digest[:2] / f"{digest}.json"


def cached(digest: str) -> list[dict] | None:
    path = _cache_file(digest)
    try:
        if time.time() - path.stat().st_mtime > CACHE_DAYS * 86400:
            return None
        answers = json.loads(path.read_text(encoding="utf-8"))
        return answers if isinstance(answers, list) else None
    except (OSError, ValueError):
        return None


def remember(digest: str, answers: list[dict]) -> None:
    path = _cache_file(digest)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(answers), encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        logger.debug("judge cache write failed: %s", exc)


def ask(url: str, snippets: list[dict], *, source: str, tool: str, request: str, client: str,
        timeout: float) -> list[dict] | None:
    """POST the snippets; the judge's answers ([{leaf, first, last, injection, type, confidence}]) or None."""
    key = api_key()
    if not key or not snippets:
        return None
    body = json.dumps({
        "source": source[:300],
        "tool": tool[:120],
        "client": client,
        "request": request[:_MAX_REQUEST],
        "snippets": [{k: s[k] for k in ("leaf", "first", "last", "context_first", "text", "signal")} for s in snippets],
    }).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
        "User-Agent": "CloudByte-Shield/1",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as resp:
            data = json.loads(resp.read(65_536).decode("utf-8"))
    except Exception as exc:     # network, HTTP error, timeout, bad JSON: the local verdict stands
        logger.info("injection shield judge unavailable: %s", exc)
        return None
    answers = data.get("answers") if isinstance(data, dict) else None
    if not isinstance(answers, list):
        return None
    return [a for a in answers if isinstance(a, dict)][:len(snippets)]
