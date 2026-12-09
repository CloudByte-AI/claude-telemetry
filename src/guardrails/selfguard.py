"""
Self-protection - the agent may not change its own guardrails, nor the
security scanning profiles (~/.cloudbyte/security/), which it could otherwise
edit to stop its prompts being scanned.

Checked before any profile, whenever a guardrails policy is active, and not
something a profile can turn off: a rule that let the agent rewrite the policy
files would let it lift every other rule. Reading them stays allowed.

What counts as a change to ~/.cloudbyte/guardrails/ or ~/.cloudbyte/security/:
    - a Write / Edit / Delete (or Cursor's equivalents) on a path inside it
    - a shell command that redirects output into it (`> file`, `>> file`)
    - a shell command that changes files (rm, mv, cp, tee, sed, Set-Content,
      ...) or runs an interpreter (python, node, powershell, ...) and names a
      path inside it - by any spelling, including `$HOME/.cloudbyte/...` or
      `%USERPROFILE%\\.cloudbyte\\...`, which a lexical resolver cannot expand

Best effort by nature: a command can build the path at run time. A file the
organisation manages is put back when it is found changed, and the change is
reported, so a managed policy cannot be lifted quietly either way.
"""

from __future__ import annotations

import re

from src.common.paths import get_guardrails_dir, get_security_dir
from src.guardrails.decision import DENY, SCOPE_BUILTIN, SOURCE_POLICY, WARN, Decision
from src.guardrails.toolcall import KIND_SHELL, WRITE_KINDS, ToolCall, resolve_path

RULE_ID = "cb.self.guardrails-files"

REASON = (
    "Guardrails and security scanning policy files can only be changed by you or your "
    "organisation, not by the agent. Edit the file yourself, or ask your admin to change "
    "your organisation's policy."
)

# Commands that change files, and interpreters that can (`python -c "open(...)"`).
# Lowercase; command names are compared lowercased.
_CHANGING_COMMANDS = frozenset({
    "rm", "rmdir", "unlink", "del", "erase", "rd", "mv", "move", "ren", "rename",
    "cp", "copy", "xcopy", "robocopy", "install", "ln", "mkdir", "md", "touch",
    "truncate", "tee", "sed", "dd", "chmod", "chown", "icacls", "attrib", "takeown",
    "remove-item", "move-item", "copy-item", "rename-item", "new-item", "set-content",
    "add-content", "out-file", "clear-content", "set-itemproperty",
    "ri", "mi", "cpi", "rni", "ni", "sc", "ac", "clc",
})
_INTERPRETERS = frozenset({
    "python", "python3", "py", "pythonw", "node", "deno", "bun", "ruby", "perl", "php",
    "bash", "sh", "zsh", "dash", "cmd", "powershell", "pwsh",
})

# `.cloudbyte/guardrails` or `.cloudbyte\security` (and so on), however the
# home part is spelled.
_GUARDRAILS_MENTION = re.compile(
    r"\.cloudbyte[\\/]+(?:guardrails|security|provguard)(?:[\\/]|$|[\s\"'])", re.IGNORECASE)


def _protected_roots() -> list[str]:
    from src.guardrails.workspaces import normalise_root
    roots = (normalise_root(str(get_guardrails_dir())), normalise_root(str(get_security_dir())),
             normalise_root(str(get_guardrails_dir().parent / "provguard")))
    return [root for root in roots if root]


def _inside(path: str | None, root: str) -> bool:
    from src.guardrails.workspaces import normalise_root
    normalised = normalise_root(path)
    return bool(normalised) and (normalised == root or normalised.startswith(root.rstrip("/") + "/"))


def _deny(target: str | None) -> Decision:
    return Decision(
        action=DENY,
        reason=REASON,
        alert_level=WARN,
        rule_id=RULE_ID,
        source=SOURCE_POLICY,
        policy_scope=SCOPE_BUILTIN,
        target=target,
    )


def check(call: ToolCall) -> Decision | None:
    """A deny when this call would change the protected policy files, else None. Never raises."""
    try:
        roots = _protected_roots()
        if not roots:
            return None

        def inside_any(path: str | None) -> bool:
            return any(_inside(path, root) for root in roots)

        if call.kind in WRITE_KINDS:
            for path in call.file_paths:
                if inside_any(path):
                    return _deny(path)
            return None

        if call.kind != KIND_SHELL:
            return None

        for command in call.commands:
            for target in command.redirects:
                resolved = resolve_path(target, call.cwd)
                if inside_any(resolved) or _GUARDRAILS_MENTION.search(target or ""):
                    return _deny(resolved or target)

            name = (command.command_name or "").lower()
            if name.endswith(".exe"):
                name = name[:-4]
            if name not in _CHANGING_COMMANDS and name not in _INTERPRETERS:
                continue
            for operand in command.subcommand_path:
                resolved = resolve_path(operand, call.cwd)
                if inside_any(resolved):
                    return _deny(resolved)
            if _GUARDRAILS_MENTION.search(command.raw or ""):
                return _deny(None)
        return None
    except Exception:
        return None


# --- Injection defence (provguard) state ------------------------------------
#
# Used by policy_entry when Guardrails is NOT active and provguard is in
# enforce: only ~/.cloudbyte/provguard is protected, under provguard's own rule
# and wording. Besides the direct spellings check() catches, it also stops the
# indirect ways an agent could delete its own taint record: a glob under
# ~/.cloudbyte (`rm -rf ~/.cloudbyte/prov*`), a home variable ($HOME, ${HOME},
# %USERPROFILE%, $env:USERPROFILE), deleting or moving ~/.cloudbyte or
# anything under it, and `find ~/.cloudbyte ... -delete | -exec rm`.
#
# Known limit: a script file that deletes the state (`python wipe.py`) names
# no path here; only provguard's pg.exec rule sees it.

PROVGUARD_RULE_ID = "pg.self.state"

PROVGUARD_REASON = (
    "its session state can only be changed by you, not by the agent. "
    "To lift a taint, type {clear} yourself; to change the injection defence settings, "
    "edit ~/.cloudbyte/provguard/profile.yaml yourself."
)

# Commands that delete or move what they name. PowerShell's Remove-Item and
# Move-Item (and their aliases) already normalise to rm / mv in the parser.
_REMOVING_COMMANDS = frozenset({
    "rm", "rmdir", "unlink", "del", "erase", "rd", "mv", "move", "ren", "rename",
    "remove-item", "move-item", "rename-item", "ri", "mi", "rni", "shred", "rimraf",
})
_FIND_EXEC = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
_GLOB = re.compile(r"[*?\[\]]")
# `~`, `$HOME`, `${HOME}`, `%USERPROFILE%`, `$env:USERPROFILE` at the start of a path.
_HOME_PREFIX = re.compile(
    r"^(?:~|\$\{?home\}?|%userprofile%|\$env:userprofile|%homedrive%%homepath%)(?=$|[\\/.])",
    re.IGNORECASE)
_PROVGUARD_MENTION = re.compile(r"\.cloudbyte[\\/]+provguard(?:[\\/]|$|[\s\"'])", re.IGNORECASE)
# `.cloudbyte` as a whole path component, or a glob that could stand for it or for something in it.
_CLOUDBYTE_MENTION = re.compile(r"\.cloudbyte(?:[\\/]|$|[\s\"'])", re.IGNORECASE)
_CLOUDBYTE_GLOB = re.compile(r"\.cloud[^\s\"'\\/]*[*?\[]|\.cloudbyte[\\/]+[^\s\"']*[*?\[]", re.IGNORECASE)


def _expand_home(text: str) -> str:
    """`$HOME/.cloudbyte` and friends with the home folder spelled out. Never raises."""
    text = str(text).strip().strip('"').strip("'")
    match = _HOME_PREFIX.match(text)
    if not match:
        return text
    rest = text[match.end():]
    if rest and rest[0] not in "\\/":
        rest = "/" + rest       # cmd's parse can drop the backslash: `%USERPROFILE%.cloudbyte`
    from src.common.paths import get_home_dir
    return str(get_home_dir()).replace("\\", "/").rstrip("/") + rest.replace("\\", "/")


def _glob_hits(pattern: str, paths: tuple[str, ...]) -> bool:
    """Whether a glob could name one of `paths`, one path segment per wildcard (as shells expand)."""
    import fnmatch
    wanted = pattern.lower().rstrip("/").split("/")
    for path in paths:
        parts = path.rstrip("/").split("/")
        if len(parts) == len(wanted) and all(fnmatch.fnmatchcase(p, w) for p, w in zip(parts, wanted)):
            return True
    return False


def _find_removes(argv: tuple[str, ...]) -> bool:
    """`find ... -delete`, or `-exec` / `-ok` running a command that changes files."""
    lowered = [a.lower() for a in argv]
    if "-delete" in lowered:
        return True
    for index, token in enumerate(lowered[:-1]):
        if token in _FIND_EXEC:
            name = lowered[index + 1].replace("\\", "/").rsplit("/", 1)[-1]
            name = name[:-4] if name.endswith(".exe") else name
            if name in _REMOVING_COMMANDS or name in _CHANGING_COMMANDS or name in _INTERPRETERS:
                return True
    return False


def _provguard_deny(target: str | None, clear_command: str) -> Decision:
    return Decision(
        action=DENY,
        reason=PROVGUARD_REASON.format(clear=clear_command),
        alert_level=WARN,
        rule_id=PROVGUARD_RULE_ID,
        source=SOURCE_POLICY,
        policy_scope=SCOPE_BUILTIN,
        target=target,
        module="provguard",
    )


def check_provguard(call: ToolCall, clear_command: str = "#cloudbyte-clear") -> Decision | None:
    """A provguard deny when this call would change ~/.cloudbyte/provguard, else None. Never raises."""
    try:
        from src.guardrails.workspaces import normalise_root
        cloudbyte = normalise_root(str(get_guardrails_dir().parent))
        provguard = normalise_root(str(get_guardrails_dir().parent / "provguard"))
        if not cloudbyte or not provguard:
            return None
        # The state folder and every folder above it inside ~/.cloudbyte: a glob
        # that matches any of these can take the state with it.
        targets = (provguard, cloudbyte)

        def resolve(operand: str | None) -> str | None:
            if not operand:
                return None
            return normalise_root(resolve_path(_expand_home(operand), call.cwd) or "")

        def reaches(operand: str | None, removing: bool) -> str | None:
            """The resolved operand when it could change the state, else None."""
            resolved = resolve(operand)
            if not resolved:
                return None
            if _inside(resolved, provguard):
                return resolved
            under = _inside(resolved, cloudbyte)
            if _GLOB.search(operand or "") and (under or _glob_hits(resolved, targets)):
                return resolved
            if removing and under:
                return resolved
            return None

        if call.kind in WRITE_KINDS:
            for path in call.file_paths:
                if _inside(path, provguard) or _inside(resolve(path), provguard):
                    return _provguard_deny(path, clear_command)
            return None

        if call.kind != KIND_SHELL:
            return None

        for command in call.commands:
            raw = command.raw or ""
            for target in command.redirects:
                hit = reaches(target, removing=False)
                if hit or _PROVGUARD_MENTION.search(target or ""):
                    return _provguard_deny(hit or target, clear_command)

            name = (command.command_name or "").lower()
            if name.endswith(".exe"):
                name = name[:-4]
            if name == "find":
                if not _find_removes(tuple(command.argv)):
                    continue
                # find's start folders are the operands before its first expression.
                starts = []
                for token in command.argv:
                    if token.startswith(("-", "(", "!")):
                        break
                    starts.append(token)
                for start in starts:
                    hit = reaches(start, removing=True)
                    if hit:
                        return _provguard_deny(hit, clear_command)
                if _CLOUDBYTE_MENTION.search(raw) or _CLOUDBYTE_GLOB.search(raw):
                    return _provguard_deny(None, clear_command)
                continue

            removing = name in _REMOVING_COMMANDS
            if not removing and name not in _CHANGING_COMMANDS and name not in _INTERPRETERS:
                continue
            for operand in command.subcommand_path:
                hit = reaches(operand, removing)
                if hit:
                    return _provguard_deny(hit, clear_command)
            if _PROVGUARD_MENTION.search(raw) or _CLOUDBYTE_GLOB.search(raw):
                return _provguard_deny(None, clear_command)
            if removing and _CLOUDBYTE_MENTION.search(raw):
                return _provguard_deny(None, clear_command)
        return None
    except Exception:
        return None
