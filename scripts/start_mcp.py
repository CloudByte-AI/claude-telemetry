#!/usr/bin/env python3
"""
MCP server launcher - cross-platform, venv-aware.

Start modes (tried in order):
  1. Venv python  - used when .venv is ready and its python runs (checked with
                    `python -I -c 0` first); supports any future project deps
  2. Direct exec  - fallback when venv not yet built, or when the venv python
                    cannot be started (for example a Windows App Control block),
                    or starts and fails at once, or does not answer in time;
                    works because server.py is stdlib-only

A damaged .venv (its python missing or no program, its base Python uninstalled: "No
Python at ...", or a DLL it needs missing) is moved aside, so the next hook's `uv run`
creates a fresh one and the package repair fills it: on Windows uv does not rebuild such
an environment itself, and every hook would exit 2. Any other failure (a scanner holding
the file, an unrelated exit code) leaves the environment alone and only runs the server
in the launcher's Python this time. Never in a development checkout (.git), and not
while the signed-Python move is rebuilding the environment.

On Windows this launcher also keeps the plugin environment on a signed Python
(src/common/windows_signed_python.py). It runs on uv's interpreter, not on the
environment's launcher, so it still runs when Windows blocks that launcher and
every hook fails; it then starts the move, or tells the user what to install.

Claude Code calls this via (.mcp.json at the plugin root):
    uv tool run python "${CLAUDE_PLUGIN_ROOT}/scripts/start_mcp.py"

Cursor calls this via the same script (.cursor/mcp.json):
    uv tool run python "${CURSOR_PLUGIN_ROOT}/scripts/start_mcp.py"

`uv tool run python` (uv 0.5.26 or newer) runs this file on a Python of uv's own choosing,
in a cached environment, and never uses the session's project environment. `uv run
--no-project` would use the active virtual environment or a .venv in the session's working
folder, so a project whose .venv python cannot start (broken, or refused by Windows) would
stop the server from starting at all, before this launcher could fall back.

SessionStart / UserPromptSubmit hooks build the venv in the background (300s timeout).
On the next Claude restart the launcher automatically switches to full venv mode.
"""

import os
import runpy
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

_plugin_root = os.environ.get("CLAUDE_PLUGIN_ROOT") or os.environ.get("CURSOR_PLUGIN_ROOT")
PLUGIN_ROOT = Path(_plugin_root) if _plugin_root else Path(__file__).parent.parent
SERVER = PLUGIN_ROOT / "src" / "mcp" / "server.py"


def _venv_python() -> Path:
    if sys.platform == "win32":
        return PLUGIN_ROOT / ".venv" / "Scripts" / "python.exe"
    return PLUGIN_ROOT / ".venv" / "bin" / "python"


# Long enough for the first hook of a fresh install or update to have built the
# environment, which happens after this launcher starts.
RECHECK_DELAY_SECONDS = 45
ENVIRONMENT_POLL_SECONDS = 1.0
# A python that does not start within this is not used; it is not called broken either.
PROBE_TIMEOUT_SECONDS = 15
POLICY_BLOCK_ERRORS = (4551, 1260)      # App Control policy; blocked by group policy
# What a damaged environment gives, and only that, makes it "broken" (moved aside): its python
# is missing or no program it can run, its base Python is gone (the venv launcher prints
# "No Python at ..." and exits 103), or Windows cannot load it (a DLL or entry point missing,
# a bad image). Any other failure (access denied while a scanner holds the file, an unrelated
# exit code) only means "not this time": the environment is left alone.
BROKEN_START_ERRORS = (2, 3, 193, 216)  # file or path not found; not a valid program
BROKEN_ERRNOS = (2, 8)                  # ENOENT, ENOEXEC
BROKEN_EXIT_CODES = (103, 0xC0000135, 0xC0000139, 0xC000007B)
BASE_PYTHON_GONE = "No Python at"
PARK_ATTEMPTS = 5
_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0     # CREATE_NO_WINDOW
# Each start's outcome, for the plugin health report (src/common/plugin_health.py).
STARTS_FILE_PARTS = (".cloudbyte", "package_repair", "mcp-starts.json")
STARTS_KEPT = 20


def _record_start(state: str, served_by: str, detail: str = "") -> None:
    """Keep this start's outcome: the plugin Python's probe state (runs, missing, blocked,
    broken, unknown, start_failed) and which Python serves (plugin or launcher). The last
    STARTS_KEPT starts and a count per state. Off with CLOUDBYTE_MCP_START_RECORD_DISABLED.
    Never raises; standard library only."""
    if os.environ.get("CLOUDBYTE_MCP_START_RECORD_DISABLED", "").strip() in ("1", "true", "yes"):
        return
    try:
        import json
        path = Path.home().joinpath(*STARTS_FILE_PARTS)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                data = {}
        except (OSError, ValueError):
            data = {}
        entry = {"at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "state": state, "served_by": served_by,
                 "detail": detail[:300], "platform": sys.platform}
        recent = [e for e in data.get("recent", []) if isinstance(e, dict)][-(STARTS_KEPT - 1):] + [entry]
        counts = data.get("counts") if isinstance(data.get("counts"), dict) else {}
        counts[state] = int(counts.get(state, 0) or 0) + 1
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        temporary.write_text(json.dumps({"last": entry, "recent": recent, "counts": counts}, indent=1),
                             encoding="utf-8")
        os.replace(temporary, path)
    except Exception:
        pass


def _probe(python: Path) -> tuple[str, str]:
    """
    Whether the environment's python can run: ("runs", ""), ("blocked", why) when
    Windows refuses to start it, ("broken", why) when it is damaged (BROKEN_* above:
    missing, no program, its base Python gone, a DLL missing), ("failed", why) when it
    did not run for any other reason, ("unknown", why) when it does not answer in time.
    Only "broken" moves the environment aside. Its stdin is never the server's pipe.
    """
    try:
        result = subprocess.run([str(python), "-I", "-c", "0"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                timeout=PROBE_TIMEOUT_SECONDS, creationflags=_NO_WINDOW)
    except subprocess.TimeoutExpired:
        return "unknown", f"no answer in {PROBE_TIMEOUT_SECONDS}s"
    except OSError as exc:
        winerror = getattr(exc, "winerror", None)
        if winerror in POLICY_BLOCK_ERRORS:
            return "blocked", str(exc)
        damaged = winerror in BROKEN_START_ERRORS if winerror is not None else exc.errno in BROKEN_ERRNOS
        return ("broken" if damaged else "failed"), str(exc)
    if result.returncode == 0:
        return "runs", ""
    stderr = result.stderr.decode("utf-8", "replace").strip()
    lines = stderr.splitlines()
    why = lines[-1] if lines else f"exit code {result.returncode}"
    damaged = (result.returncode & 0xFFFFFFFF) in BROKEN_EXIT_CODES or BASE_PYTHON_GONE in stderr
    return ("broken" if damaged else "failed"), why


def _park_broken_environment() -> bool:
    """Move PLUGIN_ROOT/.venv aside and delete it (see the module docstring). True when it
    was moved. Never raises."""
    try:
        if (PLUGIN_ROOT / ".git").exists():
            return False
        try:
            if _signed_python_module().rebuild_in_progress(PLUGIN_ROOT):
                return False
        except Exception:
            pass
        parked = PLUGIN_ROOT / f".venv.broken-{int(time.time())}"
        for attempt in range(PARK_ATTEMPTS):        # a scanner may hold a file for a moment
            try:
                os.replace(PLUGIN_ROOT / ".venv", parked)
                break
            except OSError:
                if attempt == PARK_ATTEMPTS - 1:
                    return False
                time.sleep(0.2)
        shutil.rmtree(parked, ignore_errors=True)   # what stays is removed with the other parked ones
        print("CloudByte: the plugin's Python environment was broken; the next prompt recreates it.",
              file=sys.stderr)
        return True
    except Exception:
        return False


def _signed_python_module():
    if str(PLUGIN_ROOT) not in sys.path:
        sys.path.insert(0, str(PLUGIN_ROOT))
    from src.common import windows_signed_python

    return windows_signed_python


def _start_signed_python_check(trigger: str, launcher_blocked: bool = False,
                               delay: float = 0.0, until_environment: bool = False) -> None:
    """
    Windows only: keep the environment on a signed Python. When Windows already
    blocks the environment's python, the check starts at once in its own
    process, because the client may close this launcher within a second (the
    session's first prompt was blocked); that process also shows the steps when
    no signed Python is installed. Otherwise it runs later on a daemon thread:
    after `delay`, or with `until_environment` as soon as the environment's python
    appears (at most `delay`), because the first hook of an update creates it on
    uv's own Python, which Windows may block, and every prompt fails until the move.
    Writes nothing to stdout (the MCP channel). Never raises.
    """
    if sys.platform != "win32":
        return
    try:
        signed = _signed_python_module()
        if launcher_blocked:
            signed.start_check(trigger, PLUGIN_ROOT, launcher_blocked=True)
            return

        def run() -> None:
            deadline = time.monotonic() + delay
            while time.monotonic() < deadline:
                if until_environment and _venv_python().exists():
                    break
                time.sleep(ENVIRONMENT_POLL_SECONDS if until_environment else max(0.0, deadline - time.monotonic()))
            try:
                signed.ensure_signed_environment(trigger, PLUGIN_ROOT)
            except Exception:
                pass

        threading.Thread(target=run, name="cloudbyte-signed-python", daemon=True).start()
    except Exception:
        pass


def main() -> None:
    python = _venv_python()
    state, detail = _probe(python) if python.exists() else ("missing", "")
    _record_start(state, "plugin" if state == "runs" else "launcher", detail)

    if state == "runs":
        try:
            if sys.platform == "win32":
                # Checks again once the session is running: a fresh install or
                # update builds the environment after this launcher starts.
                _start_signed_python_check("mcp_recheck", delay=RECHECK_DELAY_SECONDS)
                # On Windows, os.execv does NOT replace the current process - it
                # spawns a new child and exits the caller.  When the caller exits,
                # uv run (which is waiting for its subprocess) also exits, and
                # Cursor/Claude detects the top-level process death and closes the
                # stdio pipe before tools/list is ever sent.  Use subprocess.run
                # instead: this process stays alive (blocking on the child), the
                # pipe stays open, and the venv Python still handles the server.
                proc = subprocess.run([str(python), str(SERVER)])
                sys.exit(proc.returncode)
            # On Unix/macOS execv truly replaces the current process (same PID,
            # same file descriptors) - safe to use here.
            os.execv(str(python), [str(python), str(SERVER)])
        except OSError as exc:
            # The environment's python cannot be started. The server needs only
            # the standard library, so it runs in this interpreter instead.
            print(f"CloudByte: the plugin's Python could not start ({exc}); "
                  "running the observation server in the launcher's Python.", file=sys.stderr)
            blocked = getattr(exc, "winerror", None) in POLICY_BLOCK_ERRORS
            _record_start("start_failed", "launcher", str(exc))
            _start_signed_python_check("mcp_blocked", launcher_blocked=blocked)
    elif state == "missing":
        _start_signed_python_check("mcp_recheck", delay=RECHECK_DELAY_SECONDS, until_environment=True)
    else:
        print(f"CloudByte: the plugin's Python could not start ({detail}); "
              "running the observation server in the launcher's Python.", file=sys.stderr)
        if state == "blocked":
            _start_signed_python_check("mcp_blocked", launcher_blocked=True)
        else:
            parked = state == "broken" and _park_broken_environment()
            _start_signed_python_check("mcp_recheck", delay=RECHECK_DELAY_SECONDS, until_environment=parked)
    # Fallback mode: venv not built yet, or its python cannot start - run
    # server.py directly. Works as long as server.py only needs stdlib.
    sys.path.insert(0, str(PLUGIN_ROOT))
    runpy.run_path(str(SERVER), run_name="__main__")


if __name__ == "__main__":
    main()
