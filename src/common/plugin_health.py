"""
Plugin health: how the plugin's own parts are doing on this machine, in one report.

    hooks       every run of the plugin's hooks the client recorded (HOOK_RUN: Claude Code's
                transcript hook records, Stop's own summary): runs, failures, cancellations
                (a hook that hit its timeout), median / p95 / max time, per hook
    mcp         the observation server's recent starts (scripts/start_mcp.py: which Python
                served, and why when not the plugin's own)
    uv          the last uv version check (src/common/uv_minimum_version.py)
    waiting     items not yet in the database: outbox kinds, guardrail audit events, shell
                before-snapshots with no after-step yet
    new_fields  hook payload or transcript fields first seen in the window for an event whose
                fields were known before it (a client update changed what it sends)
    problems    the lines above that need a look, in plain words

report() never raises: a part that cannot be read says so. `python -m src.main health`
prints it (`--json` for the data, `--days N` for the window).
"""

import json
import os
import statistics
from datetime import datetime, timedelta, timezone

DEFAULT_DAYS = 7
OLD_WAITING_SECONDS = 86400


def report(conn=None, days: int = DEFAULT_DAYS) -> dict:
    """The health report of the last `days` days."""
    result = {"days": days, "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    result["plugin_version"] = _plugin_version()
    for name, part in (("hooks", lambda: _hooks(conn, days)), ("new_fields", lambda: _new_fields(conn, days)),
                       ("schema_version", lambda: _schema_version(conn)), ("mcp", _mcp_starts), ("uv", _uv),
                       ("waiting", _waiting)):
        try:
            result[name] = part()
        except Exception as exc:
            result[name] = {"error": f"{type(exc).__name__}: {exc}"}
    result["problems"] = _problems(result)
    return result


def _connection(conn):
    if conn is not None:
        return conn
    from src.db.manager import get_db_connection
    return get_db_connection()


def _plugin_version():
    try:
        from src import __version__
        return __version__
    except Exception:
        return None


def _schema_version(conn):
    return _connection(conn).execute("PRAGMA user_version").fetchone()[0]


def _tables(conn) -> set:
    return {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def _hooks(conn, days: int) -> list:
    conn = _connection(conn)
    if "HOOK_RUN" not in _tables(conn):
        return []
    from src.common.time_utils import to_ist
    cutoff = to_ist(datetime.now(timezone.utc) - timedelta(days=days))
    groups: dict = {}
    for event, command, outcome, duration in conn.execute(
            "SELECT hook_event, hook_command, outcome, duration_ms FROM HOOK_RUN WHERE timestamp >= ?", (cutoff,)):
        group = groups.setdefault((event or "?", command or "?"), {"outcomes": {}, "durations": []})
        group["outcomes"][outcome or "unknown"] = group["outcomes"].get(outcome or "unknown", 0) + 1
        if isinstance(duration, int):
            group["durations"].append(duration)
    rows = []
    for (event, command), group in sorted(groups.items()):
        durations = sorted(group["durations"])
        outcomes = group["outcomes"]
        rows.append({
            "hook_event": event, "hook_command": command, "runs": sum(outcomes.values()),
            "errors": outcomes.get("error", 0), "cancelled": outcomes.get("cancelled", 0),
            "blocking": outcomes.get("blocking", 0),
            "median_ms": int(statistics.median(durations)) if durations else None,
            "p95_ms": durations[min(len(durations) - 1, int(len(durations) * 0.95))] if durations else None,
            "max_ms": durations[-1] if durations else None,
        })
    return rows


def _new_fields(conn, days: int) -> list:
    conn = _connection(conn)
    if "CAPTURE_FINGERPRINT" not in _tables(conn):
        return []
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    known: dict = {}
    recent: dict = {}
    for source, event, keys_json, version, first_seen in conn.execute(
            "SELECT source, event_name, keys_json, client_version, first_seen FROM CAPTURE_FINGERPRINT"):
        try:
            keys = set(json.loads(keys_json))
        except (TypeError, ValueError):
            continue
        target = recent if (first_seen or "") >= cutoff else known
        target.setdefault((source, event), []).append((keys, version, first_seen))
    changes = []
    for (source, event), sightings in sorted(recent.items()):
        before = set().union(*(keys for keys, _, _ in known.get((source, event), [])))
        if not before:
            continue                                   # an event first seen in the window
        added = set().union(*(keys for keys, _, _ in sightings)) - before
        if added:
            versions = sorted({v for _, v, _ in sightings if v})
            changes.append({"source": source, "event_name": event, "added": sorted(added),
                            "client_versions": versions})
    return changes


def _mcp_starts():
    from pathlib import Path
    path = Path.home() / ".cloudbyte" / "package_repair" / "mcp-starts.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"recorded": False}
    return {"recorded": True, "last": data.get("last"), "counts": data.get("counts") or {},
            "recent": data.get("recent") or []}


def _uv():
    from src.common.uv_minimum_version import MINIMUM_VERSION, state_path, version_text
    try:
        state = json.loads(state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {"checked_at": None}
    if not isinstance(state, dict):
        state = {"checked_at": None}
    state.setdefault("minimum", version_text(MINIMUM_VERSION))
    return state


def _count(directory, suffix: str) -> tuple:
    """(how many files with this suffix, age in seconds of the oldest) in a folder."""
    try:
        with os.scandir(directory) as entries:
            times = [entry.stat().st_mtime for entry in entries if entry.name.endswith(suffix)]
    except OSError:
        return 0, None
    if not times:
        return 0, None
    import time
    return len(times), int(time.time() - min(times))


def _waiting() -> dict:
    from src.common import outbox
    waiting = {"outbox": {}}
    try:
        with open(outbox.stats_path(), "r", encoding="utf-8") as f:
            dropped = json.load(f)
    except (OSError, ValueError):
        dropped = {}
    for kind in outbox.HANDLER_MODULES:
        count, oldest = _count(str(outbox.outbox_dir(kind)), outbox.ITEM_SUFFIX)
        set_aside, _ = _count(str(outbox.outbox_dir(kind) / outbox.FAILED_DIR), outbox.ITEM_SUFFIX)
        waiting["outbox"][kind] = {"items": count, "oldest_seconds": oldest, "set_aside": set_aside,
                                   "dropped": dropped.get(kind) if isinstance(dropped.get(kind), dict) else {}}
    try:
        from src.guardrails import spool
        count, oldest = _count(str(spool.spool_dir()), ".json")
        waiting["guardrails_audit"] = {"items": count, "oldest_seconds": oldest}
    except Exception:
        pass
    try:
        from src.capture.snapshot import _shell_dir
        count, oldest = _count(os.path.join(_shell_dir(), "pending"), ".json")
        waiting["shell_snapshots"] = {"items": count, "oldest_seconds": oldest}
    except Exception:
        pass
    return waiting


def _problems(result: dict) -> list:
    problems = []
    for row in result.get("hooks") if isinstance(result.get("hooks"), list) else []:
        name = f"{row['hook_event']} ({row['hook_command']})"
        if row["cancelled"]:
            problems.append(f"{name}: {row['cancelled']} of {row['runs']} runs were cancelled (timed out)")
        if row["errors"]:
            problems.append(f"{name}: {row['errors']} of {row['runs']} runs failed")
        if row["blocking"]:
            problems.append(f"{name}: {row['blocking']} of {row['runs']} runs blocked the client")
    mcp = result.get("mcp") if isinstance(result.get("mcp"), dict) else {}
    last = mcp.get("last") if isinstance(mcp.get("last"), dict) else None
    if last and last.get("state") != "runs":
        problems.append(f"Observation server: the last start ran on the launcher's Python "
                        f"(plugin Python: {last.get('state')})")
    uv = result.get("uv") if isinstance(result.get("uv"), dict) else {}
    if uv.get("meets_minimum") is False:
        problems.append(f"uv {uv.get('version')} is older than {uv.get('minimum')}: the observation server "
                        f"cannot start. Run: uv self update")
    waiting = result.get("waiting") if isinstance(result.get("waiting"), dict) else {}
    parts = [(f"outbox {kind}", info) for kind, info in (waiting.get("outbox") or {}).items()]
    parts += [(name, waiting[name]) for name in ("guardrails_audit",) if isinstance(waiting.get(name), dict)]
    for name, info in parts:
        if info.get("items") and (info.get("oldest_seconds") or 0) > OLD_WAITING_SECONDS:
            problems.append(f"{name}: {info['items']} items waiting, the oldest for over a day")
        if info.get("set_aside"):
            problems.append(f"{name}: {info['set_aside']} items its handler could not write (set aside)")
    for change in result.get("new_fields") if isinstance(result.get("new_fields"), list) else []:
        problems.append(f"{change['source']} {change['event_name']}: new fields {', '.join(change['added'])}")
    for name in ("hooks", "new_fields", "mcp", "uv", "waiting", "schema_version"):
        if isinstance(result.get(name), dict) and result[name].get("error"):
            problems.append(f"{name}: could not be read ({result[name]['error']})")
    return problems


def render_text(result: dict) -> str:
    """The report as plain text for a person."""
    lines = [f"CloudByte plugin health, last {result['days']} days",
             f"Plugin {result.get('plugin_version') or '?'}, database schema {result.get('schema_version')}", ""]
    problems = result.get("problems") or []
    lines.append("Needs a look:" if problems else "Needs a look: nothing")
    lines += [f"  {i}. {p}" for i, p in enumerate(problems, start=1)]
    lines += ["", "Hooks (as the client recorded them):"]
    hooks = result.get("hooks")
    if isinstance(hooks, list) and hooks:
        for row in hooks:
            lines.append(f"  {row['hook_event']} ({row['hook_command']}): {row['runs']} runs, median "
                         f"{row['median_ms']} ms, p95 {row['p95_ms']} ms, max {row['max_ms']} ms, failed "
                         f"{row['errors']}, cancelled {row['cancelled']}")
    else:
        lines.append("  no runs recorded")
    mcp = result.get("mcp") if isinstance(result.get("mcp"), dict) else {}
    lines += ["", "Observation server starts:"]
    if mcp.get("recorded") and isinstance(mcp.get("last"), dict):
        last = mcp["last"]
        lines.append(f"  last: {last.get('at')}, served by the {last.get('served_by')} Python "
                     f"(plugin Python: {last.get('state')})")
        lines.append("  all: " + ", ".join(f"{k} {v}" for k, v in sorted(mcp.get("counts", {}).items())))
    else:
        lines.append("  none recorded")
    uv = result.get("uv") if isinstance(result.get("uv"), dict) else {}
    lines += ["", "uv:", f"  {uv.get('version') or 'unknown'} (minimum {uv.get('minimum') or '?'}), "
                        f"checked {uv.get('checked_at') or 'never'}"]
    waiting = result.get("waiting") if isinstance(result.get("waiting"), dict) else {}
    lines += ["", "Waiting to be written:"]
    for kind, info in (waiting.get("outbox") or {}).items():
        extra = [f"{info['set_aside']} set aside"] if info.get("set_aside") else []
        extra += [f"{n} {reason.replace('_', ' ')}" for reason, n in (info.get("dropped") or {}).items()
                  if reason != "last_at"]
        lines.append(f"  outbox {kind}: {info.get('items', 0)}" + (f" ({', '.join(extra)})" if extra else ""))
    for name in ("guardrails_audit", "shell_snapshots"):
        if isinstance(waiting.get(name), dict):
            lines.append(f"  {name.replace('_', ' ')}: {waiting[name].get('items', 0)}")
    return "\n".join(lines)


def cli(argv: list) -> int:
    """`python -m src.main health [--json] [--days N]`. Exit code 0."""
    days = DEFAULT_DAYS
    if "--days" in argv:
        try:
            days = max(1, int(argv[argv.index("--days") + 1]))
        except (IndexError, ValueError):
            print("CloudByte: --days needs a number of days, e.g. --days 7")
            return 1
    result = report(days=days)
    print(json.dumps(result, indent=1, default=str) if "--json" in argv else render_text(result))
    return 0
