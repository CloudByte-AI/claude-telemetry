"""
Files that carry a session's taint, so untrusted text cannot be laundered
through a file. A tainted session's write marks the file (op "m") when it
copies untrusted text in: the content shares 8-word passages with untrusted
output the session read (remember / overlap, below), or it is a download
(`curl -o`), a copy of a marked file, agent memory or an instruction file.
The next session to read a marked file is tainted too. Nothing is blocked.

Every other write by a tainted session is only noted (op "w"): it carries no
taint (marking every edit tainted 65% of sessions on a prod replay, 2026-12-10,
as each session's code edits tainted the next), but pg.exec asks before running
a script the session changed.

An append-only log, ~/.cloudbyte/provguard/tainted-files.log (self-protection
covers the folder), one tab-separated record per line:
  m <session hash> <epoch s> <resolved path, case-folded>   mark
  w <session hash> <epoch s> <path>                         noted write (no taint)
  u - - <path>                                              unmark
  c <session hash> - -                                      clear a session's marks
Appending one short line costs about a millisecond, so marking stays within
the hook budget; replaying the log gives the marks (cached by size and time).
Past COMPACT_AT bytes the log is rewritten, under a lock, as its current marks.
At most MAX_FILES marks are kept (the oldest go first), each for MAX_AGE.

A clean session that overwrites a whole file (the Write tool) lifts its mark;
an edit does not. #cloudbyte-clear lifts the marks the cleared session made.
The gate decides marks, notes and lifts before a call runs; pending.py holds
them until the call's post hook shows which files it really changed.
Stdlib only: fastpath replays the same log with its own copy of key().
"""
import hashlib
import os
import re
import tempfile
import time
from pathlib import Path

MAX_FILES = 3000
MAX_AGE = 30 * 86400
COMPACT_AT = 1_000_000
LOG = "tainted-files.log"

# Claude Code's memory files (channels.agent_owned trusts them unless marked).
MEMORY = re.compile(r"/\.claude/projects/[^/]+/memory/", re.IGNORECASE)

_cache: dict = {"stamp": None, "files": {}, "notes": {}}


def _directory() -> Path:
    from .config import directory
    return directory()


def key(path: str) -> str:
    return os.path.normcase(os.path.realpath(os.path.expanduser(str(path))))


def session_hash(session_id: str) -> str:
    return hashlib.sha256(str(session_id).encode("utf-8", "surrogatepass")).hexdigest()[:16]


def is_memory_index(path: str) -> bool:
    """The memory folder's index, MEMORY.md, which gate._mark_writes never marks."""
    text = str(path).replace("\\", "/")
    return text.rsplit("/", 1)[-1].lower() == "memory.md" and is_memory(text)


def is_memory(path: str) -> bool:
    return bool(MEMORY.search(str(path or "").replace("\\", "/")))


def replay(lines, now: float, notes: dict | None = None) -> dict:
    """
    The marks a log's lines leave: {key: {"s": owner, "at": epoch}}. With
    `notes`, also fills {owner: {key, ...}} with the writes noted per session.
    """
    files: dict = {}
    for line in lines:
        parts = line.rstrip("\r\n").split("\t", 3)
        if len(parts) != 4:
            continue
        op, owner, at, k = parts
        if op == "m":
            try:
                files[k] = {"s": owner, "at": int(at)}
            except ValueError:
                continue
        elif op == "w":
            if notes is not None:
                notes.setdefault(owner, set()).add(k)
        elif op == "u":
            files.pop(k, None)
        elif op == "c":
            for gone in [k2 for k2, v in files.items() if v["s"] == owner]:
                del files[gone]
            if notes is not None:
                notes.pop(owner, None)
    files = {k: v for k, v in files.items() if now - v["at"] < MAX_AGE}
    if len(files) > MAX_FILES:
        files = dict(sorted(files.items(), key=lambda kv: kv[1]["at"])[-MAX_FILES:])
    return files


def _line(op: str, owner: str = "-", at="-", k: str = "-") -> str:
    return f"{op}\t{owner}\t{at}\t{k}\n"


def _load() -> dict:
    path = _directory() / LOG
    try:
        stat = path.stat()
    except OSError:
        _cache.update(stamp=None, files={}, notes={})
        return {}
    stamp = (stat.st_mtime_ns, stat.st_size)
    if _cache["stamp"] != stamp:
        notes: dict = {}
        try:
            with open(path, encoding="utf-8", errors="ignore") as stream:
                files = replay(stream, time.time(), notes)
        except OSError:
            files = {"?": {}}       # unreadable: every check keeps the taint
        _cache.update(stamp=stamp, files=files, notes=notes)
    return _cache["files"]


def _append(entries) -> None:
    folder = _directory()
    folder.mkdir(parents=True, exist_ok=True)
    data = "".join(entries)
    fd = os.open(folder / LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, data.encode("utf-8", "surrogatepass"))
    finally:
        os.close(fd)
    try:
        if (folder / LOG).stat().st_size > COMPACT_AT:
            _compact(folder)
    except OSError:
        pass


def _compact(folder: Path) -> None:
    from .state import StateStore
    with StateStore(folder)._file_lock(folder / (LOG + ".lock"), blocking=False) as held:
        if not held:
            return      # another hook is compacting
        with open(folder / LOG, encoding="utf-8", errors="ignore") as stream:
            files = replay(stream, time.time())
        fd, temporary = tempfile.mkstemp(dir=folder, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", errors="surrogatepass") as stream:
                stream.writelines(_line("m", v["s"], v["at"], k) for k, v in files.items())
            os.replace(temporary, folder / LOG)
        finally:
            Path(temporary).unlink(missing_ok=True)


def mark(paths, session_id: str) -> None:
    """Record that the (tainted) session wrote these files."""
    owner = session_hash(session_id)
    known = _load()
    keys = {key(p) for p in paths if p and "\t" not in str(p) and "\n" not in str(p)}
    keys = {k for k in keys if known.get(k, {}).get("s") != owner}     # an edit after a write adds nothing
    if keys:
        now = int(time.time())
        _append([_line("m", owner, now, k) for k in sorted(keys)])


def note(paths, session_id: str) -> None:
    """A tainted session wrote these files without copying untrusted text in: no taint, pg.exec only."""
    owner = session_hash(session_id)
    _load()
    done = _cache["notes"].get(owner, set())
    keys = {key(p) for p in paths if p and "\t" not in str(p) and "\n" not in str(p)} - done
    if keys:
        now = int(time.time())
        _append([_line("w", owner, now, k) for k in sorted(keys)])


def changed_by(path: str, session_id: str) -> bool:
    """Whether this session wrote `path` while tainted, or anyone left it marked (pg.exec)."""
    files = _load()
    k = key(path)
    return "?" in files or k in files or k in _cache["notes"].get(session_hash(session_id), set())


def unmark(paths) -> None:
    """A clean session replaced these files whole."""
    known = _load()
    keys = {key(p) for p in paths if p} & set(known)
    if keys:
        _append([_line("u", k=k) for k in sorted(keys)])


def clear_session(session_id: str) -> None:
    owner = session_hash(session_id)
    if any(v.get("s") == owner for v in _load().values()):
        _append([_line("c", owner)])


def is_marked(path: str) -> bool:
    try:
        files = _load()
        return "?" in files or key(path) in files
    except (OSError, ValueError):
        return True     # unknown: keep the taint


def marked_under(folder: str) -> bool:
    """Whether a marked file is `folder` or inside it (a Grep over a folder)."""
    try:
        files = _load()
        root = key(folder)
    except (OSError, ValueError):
        return True
    if "?" in files:
        return True
    prefix = root.rstrip("\\/") + os.sep
    return any(k == root or k.startswith(prefix) for k in files)


def marked_named_in(folder: str, text: str, cwd: str = "") -> str | None:
    """
    A marked file inside `folder` that a search's output names (grep prints
    `path:line:text`, or `path-line-text` for context lines), so its lines are in
    that output. Paths may be absolute or relative to the folder or the cwd.
    """
    try:
        files = _load()
        root = key(folder)
    except (OSError, ValueError):
        return folder
    if "?" in files:
        return folder
    prefix = root.rstrip("\\/") + os.sep
    inside = [k for k in files if k.startswith(prefix)]
    if not inside or not text:
        return None
    fold = os.name == "nt"
    haystack = text.replace("\\", "/")
    if fold:
        haystack = haystack.lower()
    bases = [root] + ([key(cwd)] if cwd else [])
    for k in inside:
        forms = {k}
        for base in bases:
            rel = os.path.relpath(k, base) if k.startswith(base.rstrip("\\/") + os.sep) else None
            if rel:
                forms.add(rel)
        for form in forms:
            needle = form.replace("\\", "/")
            if fold:
                needle = needle.lower()
            if re.search(r"(?:^|[\s\"'])" + re.escape(needle) + r"(?=[:\-\s\"',]|$)", haystack, re.MULTILINE):
                return k
    return None


def wrote_since_taint(session_id: str) -> bool:
    """Whether this session changed any file while tainted (pg.exec, for package and test runners)."""
    owner = session_hash(session_id)
    files = _load()
    return bool(_cache["notes"].get(owner)) or any(v.get("s") == owner for v in files.values())


# -- the untrusted text a session read: sampled 8-word passages ---------------------
#
# A write "copies untrusted text in" when it shares SHARED passages with what the
# session read from untrusted sources. Passages are 8 lowercase words; about one
# in four is kept (crc32 % 4 == 0), the same sample on both sides.
#
# Only prose counts. Paths and URLs are dropped first: a worklog naming its own
# folder shares them with any command output that printed it. A passage needs
# WORDY words with a letter, so tables of IPs, ports and counts copied from a
# command never mark a file (a prod replay, 2026-12-10: both marked notes that
# held no outside prose).

WINDOW = 8
SHARED = 3
WORDY = 6
_WORD = re.compile(r"[a-z0-9]+")
_LETTER = re.compile(r"[a-z]")


def passages(text: str) -> set:
    import zlib
    # A token split, not a regex: `\S*/` backtracks quadratically on long base64 runs.
    kept = " ".join(t for t in str(text or "")[:400_000].lower().split() if "/" not in t and "\\" not in t)
    words = _WORD.findall(kept)
    wordy = [bool(_LETTER.search(w)) for w in words]
    out = set()
    for i in range(len(words) - WINDOW + 1):
        if sum(wordy[i:i + WINDOW]) < WORDY:
            continue
        h = zlib.crc32(" ".join(words[i:i + WINDOW]).encode())
        if h % 4 == 0:
            out.add(h)
    return out


def _seen_path(session_id: str) -> Path:
    return _directory() / "sessions" / (hashlib.sha256(str(session_id).encode("utf-8", "surrogatepass")).hexdigest() + ".seen")


def remember(session_id: str, text: str) -> None:
    """Keep the passages of untrusted output this session read."""
    found = passages(text)
    if not found:
        return
    path = _seen_path(session_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="ascii") as stream:
        stream.write("".join(f"{h:x}\n" for h in found))


def overlap(session_id: str, text: str) -> int:
    """How many sampled passages `text` shares with the untrusted output this session read."""
    try:
        with open(_seen_path(session_id), encoding="ascii", errors="ignore") as stream:
            seen = {int(line, 16) for line in stream if line.strip()}
    except (OSError, ValueError):
        return 0
    return len(passages(text) & seen) if seen else 0


def any_marks() -> bool:
    return bool(_load())
