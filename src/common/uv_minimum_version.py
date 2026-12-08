"""
Tell the user when the uv on this machine is too old to start the plugin's MCP server.

The MCP server (the record_observation tool) is started with `uv tool run python`
(.mcp.json, .cursor/mcp.json), which uv supports from 0.5.26. An older uv cannot start it,
so the tool is missing while the hooks keep working (they need uv 0.4.9 or newer). The
installers never update a uv that is already installed, so a machine can keep an old one.

Contract:
  - `too_old_version_due()` runs `uv --version` at most once a day per machine and returns
    the installed version when it is older than MINIMUM_VERSION, else None. The result of
    the last check is kept in ~/.cloudbyte/package_repair/uv-version.json.
  - Nothing here raises or blocks: one short subprocess with a timeout, no console window,
    no stdin. A check whose result cannot be recorded says nothing, so a home folder that
    cannot be written never repeats the message at every session.
  - Off when CLOUDBYTE_UV_VERSION_CHECK_DISABLED is set.
  - Stdlib only.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

MINIMUM_VERSION = (0, 5, 26)            # the first uv with `uv tool run python`
CHECK_INTERVAL_SECONDS = 24 * 3600
VERSION_TIMEOUT_SECONDS = 10
KILL_SWITCH = "CLOUDBYTE_UV_VERSION_CHECK_DISABLED"
STATE_FILE_NAME = "uv-version.json"

_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0     # CREATE_NO_WINDOW
_VERSION_PATTERN = re.compile(r"\buv (\d+)\.(\d+)\.(\d+)")

UPDATE_COMMAND = "uv self update"

# Session start message (Claude Code CLI). The command sits on its own line so it can be
# copied cleanly. When uv came from a package manager, `uv self update` itself says how to
# update it instead.
TOO_OLD_MESSAGE = (
    "CloudByte: your uv ({installed}) is older than {minimum}, so the CloudByte observation "
    "tool cannot start. To fix it:\n"
    "1. Run: " + UPDATE_COMMAND + "\n"
    "2. Restart {client}."
)

# Desktop notification, for surfaces that do not show a hook's message (the VS Code
# extension, Cursor): title on one line, text on up to two, detail on one.
TOO_OLD_TITLE = "CloudByte: please update uv"
TOO_OLD_TEXT = "The observation tool needs uv {minimum} or newer. Run: " + UPDATE_COMMAND
TOO_OLD_DETAIL = "Installed: uv {installed}"


def version_text(version: tuple[int, int, int]) -> str:
    return ".".join(str(part) for part in version)


def parse_version(text: str) -> tuple[int, int, int] | None:
    """The version in `uv --version` output, e.g. "uv 0.5.25 (9c07c3fc5 2025-01-28)"; None
    when the text holds none."""
    match = _VERSION_PATTERN.search(text or "")
    return tuple(int(part) for part in match.groups()) if match else None


def uv_command() -> str | None:
    """The uv that started this hook (UV, set by `uv run`), else the one on PATH: the same
    uv the client finds on PATH when it starts the MCP server."""
    return os.environ.get("UV") or shutil.which("uv")


def installed_version(uv: str | None = None) -> tuple[int, int, int] | None:
    """The version `uv --version` reports; None when uv is missing, fails or says nothing
    recognisable."""
    uv = uv or uv_command()
    if not uv:
        return None
    try:
        result = subprocess.run([uv, "--version"], capture_output=True, text=True,
                                timeout=VERSION_TIMEOUT_SECONDS, stdin=subprocess.DEVNULL,
                                creationflags=_NO_WINDOW)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return parse_version(result.stdout)


def state_path() -> Path:
    try:
        from src.common.paths import get_cloudbyte_dir

        base = get_cloudbyte_dir()
    except Exception:
        base = Path.home() / ".cloudbyte"
    return base / "package_repair" / STATE_FILE_NAME


def _checked_recently(path: Path) -> bool:
    try:
        return time.time() - path.stat().st_mtime < CHECK_INTERVAL_SECONDS
    except OSError:
        return False


def _record(path: Path, uv: str | None, version: tuple[int, int, int] | None) -> bool:
    record = {
        "checked_at": datetime.now().isoformat(timespec="seconds"),
        "uv": uv,
        "version": version_text(version) if version else None,
        "minimum": version_text(MINIMUM_VERSION),
        "meets_minimum": None if version is None else version >= MINIMUM_VERSION,
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(json.dumps(record, indent=1), encoding="utf-8")
        os.replace(temporary, path)
        return True
    except OSError:
        return False


def too_old_version_due() -> tuple[int, int, int] | None:
    """
    The installed uv version when it is older than MINIMUM_VERSION and a check was due
    (at most once a day per machine); None otherwise. Never raises.
    """
    try:
        if os.environ.get(KILL_SWITCH):
            return None
        path = state_path()
        if _checked_recently(path):
            return None
        uv = uv_command()
        version = installed_version(uv)
        if not _record(path, uv, version):
            return None
        if version is None or version >= MINIMUM_VERSION:
            return None
        return version
    except Exception:
        return None


def message(installed: tuple[int, int, int], client: str) -> str:
    """The session start message for `client` ("Claude Code", "Cursor")."""
    return TOO_OLD_MESSAGE.format(installed=version_text(installed),
                                  minimum=version_text(MINIMUM_VERSION), client=client)


def notify(installed: tuple[int, int, int]) -> bool:
    """The "please update uv" desktop notification. True when it was handed to the OS.
    Never raises."""
    try:
        from src.common.notifications import WARN, Notice, show

        return show(Notice(level=WARN, title=TOO_OLD_TITLE,
                           text=TOO_OLD_TEXT.format(minimum=version_text(MINIMUM_VERSION)),
                           detail=TOO_OLD_DETAIL.format(installed=version_text(installed)),
                           tag="cloudbyte-uv-version"))
    except Exception:
        return False
