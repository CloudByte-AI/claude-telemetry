"""
Shell snapshots: the exact lines a shell command (Bash, PowerShell) changed in a git repo.

The client reports almost nothing a shell command writes, so the hooks look for themselves:

    before  PreToolUse          one `git status --porcelain=v2 -z -uall --branch` in each repo
                                the command works in (shell_targets.py: the folders it runs in
                                after any `cd`, `git -C` folders, path arguments; at most 3),
                                plus a copy of every file that already differs from HEAD (git
                                cannot give their "before" later). Saved per tool call:
                                shell/pending/<tool_use_id>.json
    after   PostToolUse, or     the same status calls. For each file that changed, the "before"
            PostToolUseFailure  is the copy (dirty or untracked before) or the HEAD blob (clean
            for a failed call   before, one `git cat-file --batch`); the lines are a difflib
                                diff in the structuredPatch hunk shape. One record per file.

Copies live in a content-addressed store (shell/blobs/<sha1>), so a file that did not change
between commands is not written again. Limits: MAX_COPY_FILE (8 MB) per file and MAX_COPY_TOTAL
(32 MB) per call; a changed file beyond them is recorded with no lines (no_diff). Excluded paths
are never copied. Reading and hashing an 8 MB file takes about 12 ms (measured 25 Nov 2026).

The diff compares only the changed middle of a file (the common start and end are trimmed); a
middle over MAX_DIFF_CELLS goes to `git diff --no-index`, which is exact and takes about 0.1 s even
for a 23,000-line file, where difflib over the whole file took 2.7 s (F21).

Rules:
  - moved code keeps its author: a rename (staged, or a plain mv of identical content, also
    between two snapshotted repos) is recorded with no lines
  - HEAD moved, or a git working-tree command (checkout, stash, reset, ...): the record is
    marked git_operation; those lines are not the assistant's writing
  - binary files (a NUL in the first 8000 bytes, git's own test) get no lines; a file with a
    byte-order mark (UTF-8, UTF-16, UTF-32: Windows PowerShell 5.1 writes UTF-16) is text
  - notes (kind "note") say where changes may be unseen or not this call's own: a background
    command (its changes land after the hook), a command the client says ran alongside another
    shell call in the same repo (shared_repo), a command that ends in a repo that was not
    snapshotted, a repo the before-snapshot had no time left for (time_limit: BEFORE_TIME_LIMIT),
    a repo skipped for SKIP_SECONDS because its status was slow (over SLOW_SECONDS, SLOW_STRIKES
    times in a row), timed out or listed too many changes. The note's `until` says when the
    repo is tried again. (Before 30 Nov 2026 the skip lasted the rest of the session and slow
    calls added up over the whole session: two slow statuses days apart switched shell capture
    off for days in a long session.)

Git runs read-only (--no-optional-locks: never takes the user's index lock), with no window and
no stdin. Never raises, never prints. Stdlib only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time

SHELL_TOOLS = frozenset({"Bash", "PowerShell"})
SHELL_DIRNAME = "shell"
STATUS_TIMEOUT = 3.0
# The before-snapshot runs in the client's pre-tool hook, before the guardrails check and inside the
# same hook timeout (10 s for Claude Code). A pre-tool hook that times out does not block: the call
# runs unchecked. So the before-step stops after this long, whatever is left, and the check keeps
# the rest. One second over STATUS_TIMEOUT: the first repo always gets its full status time (so a
# hung repo is still recognised and skipped), later repos get what is left. Measured: 0.2-1.0 s
# on an idle machine for the largest local repos, 1 to 3 repos in one call.
BEFORE_TIME_LIMIT = STATUS_TIMEOUT + 1.0
SLOW_SECONDS = 1.0                  # was 0.5; a status normally takes 0.2-0.35 s on Windows
SLOW_STRIKES = 2                    # in a row: a status within SLOW_SECONDS clears them
SKIP_SECONDS = 600                  # a slow, timed-out or oversized repo is skipped this long, then tried again
MAX_COPY_FILE = 8_000_000           # F21: was 1 MB, so a shell copy of a 1.17 MB file got no lines
MAX_COPY_TOTAL = 32_000_000
MAX_ENTRIES = 5_000
MAX_DIFF_CELLS = 1_000_000           # difflib bound on the changed middle (lines before x after); above: git
GIT_DIFF_TIMEOUT = 5.0
BINARY_PROBE = 8000
STATE_TTL_SECONDS = 12 * 3600
SESSION_TTL_SECONDS = 2 * 86400
_NO_WINDOW = 0x08000000

# Commands whose file changes come from git, not from the assistant writing code.
GIT_WORKTREE_COMMAND = re.compile(
    r"\bgit\s+(?:-C\s+\S+\s+)?(?:checkout|switch|stash|pull|merge|rebase|reset|restore|"
    r"cherry-pick|revert|am|apply|clean)\b")

# Entry tuple positions (lists after a JSON round trip).
KIND, XY, HEAD_BLOB, LINE, ORIG = range(5)


# ── Small helpers ─────────────────────────────────────────────────────────────

def _shell_dir() -> str:
    from src.capture.config import capture_dir
    return os.path.join(capture_dir(), SHELL_DIRNAME)


def _safe_name(value) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", str(value or "none"))[:128]


def pending_path(tool_use_id) -> str:
    return os.path.join(_shell_dir(), "pending", _safe_name(tool_use_id) + ".json")


def _blob_path(sha: str) -> str:
    return os.path.join(_shell_dir(), "blobs", sha[:2], sha)


def _session_path(session_id) -> str:
    return os.path.join(_shell_dir(), "sessions", _safe_name(session_id) + ".json")


def _write_atomic(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temp = f"{path}.{os.getpid()}.{os.urandom(3).hex()}.tmp"
    try:
        with open(temp, "wb") as handle:
            handle.write(data)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            try:
                os.remove(temp)
            except OSError:
                pass


def _load_json(path: str):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        return None


def find_repo(start) -> str | None:
    """The working-tree root above `start` (a folder holding .git, a folder or a file)."""
    if not start:
        return None
    folder = os.path.abspath(str(start))
    while True:
        if os.path.exists(os.path.join(folder, ".git")):
            return folder
        parent = os.path.dirname(folder)
        if parent == folder:
            return None
        folder = parent


def _same_path(a, b) -> bool:
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def _full(root: str, path: str) -> str:
    return os.path.join(root, *path.split("/"))


def _stat(path: str):
    """[size, mtime_ns] of a regular file, else None."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    import stat as stat_mod
    return [st.st_size, st.st_mtime_ns] if stat_mod.S_ISREG(st.st_mode) else None


def _read(path: str, limit: int | None = None):
    """The file's bytes, or None when it is missing, not a regular file or over `limit`
    (MAX_COPY_FILE when not given, read at call time)."""
    limit = MAX_COPY_FILE if limit is None else limit
    st = _stat(path)
    if st is None or st[0] > limit:
        return None
    try:
        with open(path, "rb") as handle:
            return handle.read(limit + 1)
    except OSError:
        return None


def _git(root: str, *args: str, data: bytes | None = None, timeout: float | None = None):
    import subprocess
    options = {"capture_output": True, "timeout": STATUS_TIMEOUT if timeout is None else timeout,
               "env": dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")}
    if os.name == "nt":
        options["creationflags"] = _NO_WINDOW
    if data is None:
        options["stdin"] = subprocess.DEVNULL
    else:
        options["input"] = data
    return subprocess.run(["git", "--no-optional-locks", "-C", root, *args], **options)


# ── git status ────────────────────────────────────────────────────────────────

def parse_status(output: bytes):
    """`git status --porcelain=v2 -z --branch` -> ({path: [kind, xy, head blob, line, orig]}, head).
    kind: '1' changed, '2' renamed/copied, 'u' unmerged, '?' untracked, 'R-' a rename's old path.
    Submodules are left out: their changes are not lines."""
    items = output.split(b"\0")
    entries, head, i = {}, None, 0
    while i < len(items):
        entry = items[i].decode("utf-8", "replace")
        i += 1
        if entry.startswith("# branch.oid "):
            head = entry.split(" ", 2)[2]
        elif entry.startswith("? "):
            entries[entry[2:]] = ["?", "??", None, entry, None]
        elif entry.startswith("1 "):
            parts = entry.split(" ", 8)          # 1 XY sub mH mI mW hH hI path
            if len(parts) == 9 and parts[2].startswith("N"):
                entries[parts[8]] = ["1", parts[1], parts[6], entry, None]
        elif entry.startswith("2 "):
            parts = entry.split(" ", 9)          # 2 XY sub mH mI mW hH hI Xscore path, then origPath
            orig = items[i].decode("utf-8", "replace") if i < len(items) else ""
            i += 1
            if len(parts) == 10 and parts[2].startswith("N"):
                entries[parts[9]] = ["2", parts[1], parts[6], entry, orig]
                entries.setdefault(orig, ["R-", parts[1], None, entry, None])
        elif entry.startswith("u "):
            parts = entry.split(" ", 10)
            if len(parts) == 11:
                entries[parts[10]] = ["u", parts[1], None, entry, None]
    return entries, head


def _status(root: str, timeout: float | None = None):
    """(entries, head, seconds), "timeout" past `timeout` (default STATUS_TIMEOUT), or None when
    git cannot answer."""
    import subprocess
    started = time.perf_counter()
    try:
        result = _git(root, "status", "--porcelain=v2", "-z", "-uall", "--branch", timeout=timeout)
    except subprocess.TimeoutExpired:
        return "timeout"
    except OSError:
        return None
    if result.returncode != 0:
        return None
    entries, head = parse_status(result.stdout)
    return entries, head, time.perf_counter() - started


def _head_blobs(root: str, shas) -> dict:
    """{sha: bytes} for blobs, in one `git cat-file --batch`."""
    shas = sorted({s for s in shas if s and set(s) != {"0"}})
    if not shas:
        return {}
    import subprocess
    try:
        out = _git(root, "cat-file", "--batch", data=("\n".join(shas) + "\n").encode()).stdout
    except (subprocess.TimeoutExpired, OSError):
        return {}
    found, pos = {}, 0
    for sha in shas:
        newline = out.find(b"\n", pos)
        if newline < 0:
            break
        header = out[pos:newline].split()
        if len(header) == 3 and header[1] == b"blob":
            size = int(header[2])
            found[sha] = out[newline + 1:newline + 1 + size]
            pos = newline + 1 + size + 1
        else:
            pos = newline + 1
    return found


# ── Session state: slow repos ─────────────────────────────────────────────────

def _repo_key(root: str) -> str:
    return os.path.normcase(os.path.abspath(root))


def _skip_map(state: dict) -> dict:
    """{repo key: until (epoch seconds)}. The old format (a list: skipped for the session) counts
    as nothing skipped, so a session flagged before the cool-down existed is captured again."""
    skipped = state.get("skipped")
    return skipped if isinstance(skipped, dict) else {}


def _skipped(session_id, root: str, now: float) -> bool:
    """True while this repo's skip (SKIP_SECONDS from when it was flagged) lasts."""
    state = _load_json(_session_path(session_id)) or {}
    until = _skip_map(state).get(_repo_key(root))
    return isinstance(until, (int, float)) and now < until


def _strike(session_id, root: str, now: float, force: bool = False):
    """Count a slow status for this repo. When it is the SLOW_STRIKES-th in a row (or `force`: a
    timeout, too many changes), the repo is skipped until now + SKIP_SECONDS and that time is
    returned; else None."""
    path = _session_path(session_id)
    state = _load_json(path) or {}
    strikes = state.setdefault("strikes", {})
    key = _repo_key(root)
    strikes[key] = strikes.get(key, 0) + 1
    until = None
    if force or strikes[key] >= SLOW_STRIKES:
        until = now + SKIP_SECONDS
        skipped = _skip_map(state)
        skipped[key] = until
        state["skipped"] = skipped
        strikes[key] = 0                                  # after the skip it starts over
    try:
        _write_atomic(path, json.dumps(state).encode("utf-8"))
    except OSError:
        pass
    return until


def _fast(session_id, root: str) -> None:
    """A status within SLOW_SECONDS: slow statuses before it no longer count (they must be in a row)."""
    path = _session_path(session_id)
    state = _load_json(path)
    key = _repo_key(root)
    if not state or not state.get("strikes", {}).get(key):
        return                                            # nothing to clear: no write
    state["strikes"][key] = 0
    try:
        _write_atomic(path, json.dumps(state).encode("utf-8"))
    except OSError:
        pass


def _slow_check(session_id, root: str, seconds: float, now: float):
    """After a status that answered: the skip's end time when this made the repo skipped, else None."""
    if seconds > SLOW_SECONDS:
        return _strike(session_id, root, now)
    _fast(session_id, root)
    return None


def _note(payload: dict, client: str, now: float, reason: str, repo, until: float | None = None) -> dict:
    from src.capture.edits import FORMAT_VERSION, _iso
    note = {
        "v": FORMAT_VERSION, "kind": "note", "time": _iso(now), "client": client,
        "session_id": payload.get("session_id"), "prompt_id": payload.get("prompt_id"),
        "tool_use_id": payload.get("tool_use_id"), "tool_name": payload.get("tool_name"),
        "cwd": payload.get("cwd"), "repo": repo, "reason": reason,
    }
    if until is not None:
        note["until"] = _iso(until)                       # shell changes there are unseen until then
    return note


# ── Before ────────────────────────────────────────────────────────────────────

def _store_blob(content: bytes):
    sha = hashlib.sha1(content).hexdigest()
    path = _blob_path(sha)
    try:
        if os.path.exists(path):
            os.utime(path, None)                          # still in use: keep past the TTL
        else:
            _write_atomic(path, content)
        return sha
    except OSError:
        return None


def command_roots(payload: dict) -> list:
    """The repos a shell call works in (shell_targets.py): the folders its commands run in after
    any `cd`, `git -C` folders and path arguments. Falls back to the start folder's repo."""
    cwd = payload.get("cwd")
    start = find_repo(cwd)
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    command = tool_input.get("command")
    if not cwd or not isinstance(command, str) or not command.strip():
        return [start] if start else []
    try:
        from src.capture.shell_targets import command_repos, is_powershell
        return command_repos(command, os.path.abspath(str(cwd)), is_powershell(payload.get("tool_name")), find_repo)
    except Exception:
        return [start] if start else []


def take_before(payload: dict, client: str, profile, now: float):
    """Snapshot every repo the command works in (command_roots). Returns (outcome, note records):
    'taken' when at least one repo was snapshotted, else the first repo's outcome."""
    try:
        roots = command_roots(payload)
        if not roots:
            return "no_repo", []
        session_id = payload.get("session_id")
        notes, repos, outcomes, budget = [], [], [], [0]
        deadline = time.monotonic() + BEFORE_TIME_LIMIT
        for root in roots:
            outcome, repo_state = _before_repo(payload, client, profile, now, root, notes, budget, deadline)
            outcomes.append(outcome)
            if repo_state is not None:
                repos.append(repo_state)
        if not repos:
            return outcomes[0], notes
        state = {"v": 2, "repos": repos, "time": now, "session_id": session_id,
                 "tool_use_id": payload.get("tool_use_id")}
        _write_atomic(pending_path(payload.get("tool_use_id")), json.dumps(state).encode("utf-8"))
        return "taken", notes
    except Exception:
        return "error", []


def _before_repo(payload: dict, client: str, profile, now: float, root: str, notes: list, budget: list,
                 deadline: float | None = None):
    """One repo's status and copies: (outcome, {root, head, entries, copies} or None). Notes are
    appended to `notes`; budget[0] is the bytes copied so far in this call (MAX_COPY_TOTAL);
    `deadline` (time.monotonic) ends the before-step: a repo it cuts short gets no snapshot (a
    partial one would credit its earlier changes to this call) and a time_limit note, and is not
    counted as slow unless its status used its full STATUS_TIMEOUT."""
    session_id = payload.get("session_id")
    if _skipped(session_id, root, now):
        return "skipped", None
    if deadline is None:
        deadline = time.monotonic() + BEFORE_TIME_LIMIT
    left = deadline - time.monotonic()
    if left <= 0:
        notes.append(_note(payload, client, now, "time_limit", root))
        return "time_limit", None
    status = _status(root, timeout=min(STATUS_TIMEOUT, left))
    if status == "timeout":
        if left < STATUS_TIMEOUT:
            notes.append(_note(payload, client, now, "time_limit", root))
            return "time_limit", None
        until = _strike(session_id, root, now, force=True)
        notes.append(_note(payload, client, now, "slow_repo", root, until))
        return "slow", None
    if status is None:
        return "git_failed", None
    entries, head, seconds = status
    until = _slow_check(session_id, root, seconds, now)
    if until is not None:
        notes.append(_note(payload, client, now, "slow_repo", root, until))
    if len(entries) > MAX_ENTRIES:
        until = _strike(session_id, root, now, force=True)
        notes.append(_note(payload, client, now, "too_many_changes", root, until))
        return "too_many", None

    from src.capture.edits import excluded
    copies = {}
    for path, entry in entries.items():
        if time.monotonic() > deadline:
            notes.append(_note(payload, client, now, "time_limit", root))
            return "time_limit", None
        if entry[KIND] == "R-":
            continue                                      # a rename's old path: gone from the tree
        full = _full(root, path)
        st = _stat(full)
        info = {"stat": st}
        if excluded(full, profile.exclude):
            info["excluded"] = True
        elif st is not None and st[0] <= MAX_COPY_FILE and budget[0] + st[0] <= MAX_COPY_TOTAL:
            content = _read(full)
            sha = _store_blob(content) if content is not None else None
            if sha:
                info["copy"] = sha
                budget[0] += len(content)
        copies[path] = info
    return "taken", {"root": root, "head": head, "entries": entries, "copies": copies}


# ── After ─────────────────────────────────────────────────────────────────────

# Byte-order marks, longest first (a UTF-32 LE mark starts like a UTF-16 LE one). Windows
# PowerShell 5.1 writes `>` and Out-File as UTF-16 LE with a mark, so such a file is text.
_BOMS = ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"),
         (b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"))


def decode_text(content: bytes | None) -> str | None:
    """The file's text, or None when it is binary (git's test: a NUL in the first 8000
    bytes, checked after a byte-order mark has chosen the encoding). Missing is ""."""
    if not content:
        return ""
    for bom, encoding in _BOMS:
        if content.startswith(bom):
            try:
                return content.decode(encoding)
            except UnicodeDecodeError:
                return None
    if b"\0" in content[:BINARY_PROBE]:
        return None
    return content.decode("utf-8", "replace")


def _is_binary(*contents) -> bool:
    return any(c and decode_text(c) is None for c in contents)


def _lines(content: bytes | None) -> list[str]:
    return (decode_text(content) or "").splitlines()


def diff_hunks(before: list[str], after: list[str]):
    """Hunks in the structuredPatch shape (3 context lines), or None when the change cannot be
    diffed. Only the changed middle is compared: the common start and end are trimmed first
    (difflib on the whole of a 23,000-line file took 2.7 s for a 145-line change; F21). A middle
    over MAX_DIFF_CELLS goes to `git diff --no-index` (exact, about 0.1 s for that file whatever
    the change); None when git cannot do it either."""
    import difflib
    lead = 0
    while lead < len(before) and lead < len(after) and before[lead] == after[lead]:
        lead += 1
    tail = 0
    while (tail < len(before) - lead and tail < len(after) - lead
           and before[-1 - tail] == after[-1 - tail]):
        tail += 1
    mid_a, mid_b = before[lead:len(before) - tail], after[lead:len(after) - tail]
    if len(mid_a) * len(mid_b) > MAX_DIFF_CELLS:
        return git_diff_hunks(before, after)
    codes = [("equal", 0, lead, 0, lead)]
    codes += [(tag, a1 + lead, a2 + lead, b1 + lead, b2 + lead)
              for tag, a1, a2, b1, b2 in difflib.SequenceMatcher(None, mid_a, mid_b, autojunk=False).get_opcodes()]
    codes.append(("equal", len(before) - tail, len(before), len(after) - tail, len(after)))
    return _hunks(_grouped(codes), before, after)


def _grouped(codes: list, n: int = 3) -> list:
    """difflib's get_grouped_opcodes (n lines of context) over opcodes of the whole file: empty
    codes dropped and neighbouring equal ones joined first."""
    merged: list = []
    for code in codes:
        if code[1] == code[2] and code[3] == code[4]:
            continue
        if merged and merged[-1][0] == "equal" and code[0] == "equal":
            merged[-1] = ("equal", merged[-1][1], code[2], merged[-1][3], code[4])
        else:
            merged.append(code)
    if not merged or all(c[0] == "equal" for c in merged):
        return []
    if merged[0][0] == "equal":
        _t, i1, i2, j1, j2 = merged[0]
        merged[0] = ("equal", max(i1, i2 - n), i2, max(j1, j2 - n), j2)
    if merged[-1][0] == "equal":
        _t, i1, i2, j1, j2 = merged[-1]
        merged[-1] = ("equal", i1, min(i2, i1 + n), j1, min(j2, j1 + n))
    groups, group = [], []
    for tag, i1, i2, j1, j2 in merged:
        if tag == "equal" and i2 - i1 > n + n:
            group.append((tag, i1, min(i2, i1 + n), j1, min(j2, j1 + n)))
            groups.append(group)
            group = []
            i1, j1 = max(i1, i2 - n), max(j1, j2 - n)
        group.append((tag, i1, i2, j1, j2))
    if group and not (len(group) == 1 and group[0][0] == "equal"):
        groups.append(group)
    return groups


def _hunks(groups: list, before: list[str], after: list[str]) -> list:
    hunks = []
    for group in groups:
        i1, i2, j1, j2 = group[0][1], group[-1][2], group[0][3], group[-1][4]
        lines = []
        for tag, a1, a2, b1, b2 in group:
            if tag == "equal":
                lines += [" " + x for x in before[a1:a2]]
            if tag in ("replace", "delete"):
                lines += ["-" + x for x in before[a1:a2]]
            if tag in ("replace", "insert"):
                lines += ["+" + x for x in after[b1:b2]]
        hunks.append({"old_start": i1 + 1 if i2 > i1 else i1, "old_lines": i2 - i1,
                      "new_start": j1 + 1 if j2 > j1 else j1, "new_lines": j2 - j1, "lines": lines})
    return hunks


_GIT_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def git_diff_hunks(before: list[str], after: list[str]):
    """The same hunks from `git diff --no-index -U3` of the two texts (written to temporary
    files), every option a user's git config could change pinned; None when git is missing,
    fails, times out or prints something the parser cannot vouch for."""
    import subprocess
    folder = os.path.join(_shell_dir(), "tmp")
    tag = f"{os.getpid()}-{os.urandom(4).hex()}"
    paths = (os.path.join(folder, tag + "-a"), os.path.join(folder, tag + "-b"))
    try:
        os.makedirs(folder, exist_ok=True)
        for path, lines in zip(paths, (before, after)):
            with open(path, "wb") as handle:
                handle.write(("\n".join(lines) + "\n").encode("utf-8", "replace") if lines else b"")
        options = {"capture_output": True, "timeout": GIT_DIFF_TIMEOUT, "stdin": subprocess.DEVNULL, "cwd": folder,
                   "env": dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")}
        if os.name == "nt":
            options["creationflags"] = _NO_WINDOW
        result = subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "diff.noprefix=false", "diff", "--no-index",
                                 "--no-color", "--no-ext-diff", "--no-textconv", "--diff-algorithm=myers",
                                 "--indent-heuristic", "--inter-hunk-context=0", "-U3", *paths], **options)
        if result.returncode not in (0, 1):
            return None
        return _parse_git_hunks(result.stdout.decode("utf-8", "replace"))
    except Exception:
        return None
    finally:
        for path in paths:
            try:
                os.remove(path)
            except OSError:
                pass


def _parse_git_hunks(text: str):
    """structuredPatch-shaped hunks from a unified diff with headers; None when a hunk does not
    hold the line counts its header gives."""
    hunks, hunk, left_old, left_new = [], None, 0, 0
    for line in text.split("\n"):
        if hunk is not None and (left_old or left_new):
            tag = line[:1]
            if tag == " " and left_old and left_new:
                left_old, left_new = left_old - 1, left_new - 1
            elif tag == "-" and left_old:
                left_old -= 1
            elif tag == "+" and left_new:
                left_new -= 1
            elif tag == "\\":
                continue
            else:
                return None
            hunk["lines"].append(line)
            continue
        match = _GIT_HUNK.match(line)
        if match:
            left_old = int(match.group(2)) if match.group(2) is not None else 1
            left_new = int(match.group(4)) if match.group(4) is not None else 1
            hunk = {"old_start": int(match.group(1)), "old_lines": left_old, "new_start": int(match.group(3)),
                    "new_lines": left_new, "lines": []}
            hunks.append(hunk)
    return None if (left_old or left_new) else hunks


def _blob(sha):
    if not sha:
        return None
    try:
        with open(_blob_path(sha), "rb") as handle:
            return handle.read()
    except OSError:
        return None


def _snapshot_repos(state) -> list:
    """The per-repo snapshots of a before-state: v2 lists them, v1 (one repo) is the state itself."""
    if not isinstance(state, dict):
        return []
    if state.get("v") == 2 and isinstance(state.get("repos"), list):
        return [r for r in state["repos"] if isinstance(r, dict) and r.get("root")]
    return [state] if state.get("root") else []


def take_after(payload: dict, client: str, profile, now: float, failed: bool = False):
    """The records for one shell call (changed files of every snapshotted repo, then notes), or
    None when no before-snapshot exists for it (no repo, skipped, or the before step failed)."""
    try:
        pending = pending_path(payload.get("tool_use_id"))
        state = _load_json(pending)
        repos = _snapshot_repos(state)
        if not repos:
            return None
        try:
            os.remove(pending)
        except OSError:
            pass
        notes = []
        result = payload.get("tool_response")
        if isinstance(result, dict) and result.get("backgroundTaskId"):
            notes.append(_note(payload, client, now, "background", repos[0]["root"]))
        # The client saw another shell call change files in the same repo while this one ran
        # (Claude Code: bashEditDiff.shared): some changes in these records may be that call's.
        client_diff = result.get("bashEditDiff") if isinstance(result, dict) else None
        if isinstance(client_diff, dict) and client_diff.get("shared") is True:
            notes.append(_note(payload, client, now, "shared_repo", repos[0]["root"]))
        # The after-hook's cwd is where the command ended (a kept `cd` moves it: checked live
        # 24 Nov 2026). A repo there that was not snapshotted may hold unseen changes.
        end_root = find_repo(payload.get("cwd"))
        if end_root and not any(_same_path(end_root, r["root"]) for r in repos):
            notes.append(_note(payload, client, now, "other_repo", end_root))

        records = []
        for repo in repos:
            root = repo["root"]
            status = _status(root)
            if status == "timeout":
                until = _strike(state.get("session_id"), root, now, force=True)
                notes.append(_note(payload, client, now, "slow_repo", root, until))
                continue
            if status is None:
                continue
            entries_now, head_now, seconds = status
            until = _slow_check(state.get("session_id"), root, seconds, now)
            if until is not None:
                notes.append(_note(payload, client, now, "slow_repo", root, until))
            records += _changed_records(payload, client, profile, now, failed, repo, entries_now, head_now)
        return _pair_moves(records) + notes
    except Exception:
        return None


def _changed_records(payload, client, profile, now, failed, state, entries_now, head_now):
    from src.capture.edits import _record, _with_lines, excluded

    root, before_entries, copies = state["root"], state.get("entries", {}), state.get("copies", {})
    command = (payload.get("tool_input") or {}).get("command") if isinstance(payload.get("tool_input"), dict) else None
    head_moved = head_now != state.get("head")
    git_operation = head_moved or bool(GIT_WORKTREE_COMMAND.search(str(command or "")))
    renamed_old = {e[ORIG] for p, e in entries_now.items() if e[KIND] == "2" and p not in before_entries}

    changed = []
    for path in sorted(set(before_entries) | set(entries_now)):
        was, now_entry = before_entries.get(path), entries_now.get(path)
        if (now_entry and now_entry[KIND] == "R-") or path in renamed_old:
            continue                                      # shown as the new path's rename
        full = _full(root, path)
        st_now = _stat(full)
        if was and now_entry and was[LINE] == now_entry[LINE] and copies.get(path, {}).get("stat") == st_now:
            continue                                      # same status line, same size and time
        changed.append((path, was, now_entry, full))

    blobs = _head_blobs(root, [e[HEAD_BLOB] for _, was, e, _ in changed if not was and e])
    records = []
    for path, was, now_entry, full in changed:
        content_now = _read(full)
        exists_now = os.path.lexists(full)
        renamed_from = now_entry[ORIG] if now_entry and now_entry[KIND] == "2" and not was else None
        info = copies.get(path, {})
        if was:
            before = _blob(info.get("copy"))
        else:
            sha = now_entry[HEAD_BLOB] if now_entry else None
            before = blobs.get(sha) if sha and set(sha) != {"0"} else b""

        op = ("delete" if not exists_now else "rename" if renamed_from
              else "create" if not was and before == b"" else "edit")
        record = _record(payload, client, now, full, op, None, None, None)
        record.update(source="snapshot", repo=root, head_moved=head_moved, git_operation=git_operation)
        if failed:
            record["failed"] = True
        if renamed_from:
            record["renamed_from"] = _full(root, renamed_from)

        no_diff = None
        if was and before is None:
            no_diff = "excluded" if info.get("excluded") else "no_before_copy"
        elif exists_now and content_now is None:
            no_diff = "too_large"
        elif _is_binary(before, content_now):
            no_diff = "binary"
        if no_diff:
            if before == content_now:
                continue
            record.update(no_diff=True, reason=no_diff)
            if no_diff == "excluded":
                record["excluded"] = True
            records.append(record)
            continue

        before_lines, after_lines = _lines(before), _lines(content_now)
        if before_lines == after_lines:
            # No line changed. A pure rename, or a file that appeared or went away empty
            # (`touch x`), is still a change to the tree: recorded with no lines.
            if renamed_from or op in ("create", "delete"):
                record.update(added=0, removed=0)
                records.append(_with_lines(record, profile, hunks=[]))
            continue
        hunks = diff_hunks(before_lines, after_lines)
        if hunks is None:
            record.update(no_diff=True, reason="diff_too_large")
            records.append(record)
            continue
        record["added"] = sum(1 for h in hunks for x in h["lines"] if x.startswith("+"))
        record["removed"] = sum(1 for h in hunks for x in h["lines"] if x.startswith("-"))
        record = _with_lines(record, profile, hunks=hunks)
        if op == "delete" and before:
            record["_before"] = before                    # for _pair_moves, never written
        records.append(record)
    return records


def _pair_moves(records: list) -> list:
    """A plain `mv`, within one repo or between two snapshotted repos: a deleted file and a new
    file with the same content are one rename, and moved code keeps its author, so no lines are
    credited."""
    deleted = {}
    for record in records:
        before = record.pop("_before", None)
        if before is not None:
            deleted[before] = record
    for record in list(records):
        if record["op"] == "create" and record.get("removed") == 0 and deleted:
            content = _read(record["file"])
            old = deleted.pop(content, None) if content is not None else None
            if old is not None:
                records.remove(old)
                record.update(op="rename", renamed_from=old["file"], added=0, removed=0, hunks=[])
    return records


# ── Housekeeping ──────────────────────────────────────────────────────────────

def cleanup(now: float | None = None) -> dict:
    """Remove before-snapshots never finished (a denied call has no after hook), copies no
    call has used for STATE_TTL_SECONDS, and old session files. Never raises."""
    now = time.time() if now is None else now
    removed = {"pending": 0, "blobs": 0, "sessions": 0}
    for sub, ttl, key in (("pending", STATE_TTL_SECONDS, "pending"), ("blobs", STATE_TTL_SECONDS, "blobs"),
                          ("sessions", SESSION_TTL_SECONDS, "sessions")):
        top = os.path.join(_shell_dir(), sub)
        for folder, _dirs, files in os.walk(top) if os.path.isdir(top) else []:
            for name in files:
                path = os.path.join(folder, name)
                try:
                    if now - os.stat(path).st_mtime > ttl:
                        os.remove(path)
                        removed[key] += 1
                except OSError:
                    pass
    return removed
