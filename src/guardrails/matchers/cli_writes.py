"""
Writes through a command-line client that is already signed in to a service.

`gh pr create --body "..."`, `glab mr note`, `rclone copy notes.txt drive:` and
`az storage blob upload` send text or files off the machine under the
developer's own login. No URL appears on the command line, so the fetch rules
in net.py never see them. `cli_write` names the destination when one of these
sends something, and `UploadMatcher` reports it as `net.upload`.

Only calls that send or change something count: `gh pr view`, `gh api
repos/o/r`, a GraphQL query (not a mutation) and `rclone copy remote: ./local`
return None. `gh pr merge` (vcs.push), `gh release create` (devflow.publish)
and `gh gist create` (net.py) are matched elsewhere; `gh release create` is
listed here as well, so a rule over uploads sees it too.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from src.guardrails.matchers.base import BaseMatcher, network_of
from src.guardrails.parser import Command


class CliWrite(NamedTuple):
    target: str | None
    host: str | None
    method: str
    network: str


# Subcommand pairs that send text, files or settings to the service.
_GH_WRITES = {
    "pr": frozenset({"create", "edit", "comment", "review"}),
    "issue": frozenset({"create", "edit", "comment"}),
    "release": frozenset({"create", "edit", "upload"}),
    "repo": frozenset({"create", "edit"}),
    "gist": frozenset({"edit"}),
    "secret": frozenset({"set"}),
    "variable": frozenset({"set"}),
}
_GLAB_WRITES = {
    "mr": frozenset({"create", "update", "note", "comment", "approve"}),
    "issue": frozenset({"create", "update", "note", "comment"}),
    "release": frozenset({"create", "upload"}),
    "repo": frozenset({"create"}),
    "snippet": frozenset({"create"}),
    "variable": frozenset({"set", "create", "update"}),
}
# `jira` (jira-cli and go-jira) and `linear`: the service's own host is not on
# the command line, so only the CLI is named.
_TRACKER_WRITES = {
    "issue": frozenset({"create", "edit", "update", "comment"}),
    "epic": frozenset({"create", "edit"}),
}
_GO_JIRA_WRITES = frozenset({"create", "edit", "comment"})
_SLACK_WRITES = {
    "chat": frozenset({"send", "update"}),
    "file": frozenset({"upload"}),
    "files": frozenset({"upload"}),
}

# `gh api` / `glab api`: a body or a write method. With no method given, any
# field makes the request a POST.
_API_FIELDS = frozenset({"-f", "-F", "--field", "--raw-field", "--input"})
_API_METHOD = frozenset({"-X", "--method"})
_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_MUTATION = re.compile(r"\bmutation\b", re.IGNORECASE)

_AZ_UPLOADS = frozenset({"upload", "upload-batch", "sync"})
_RCLONE_SENDS = frozenset({"copy", "copyto", "sync", "move", "moveto", "bisync"})
# `name:path` for an rclone remote; a Windows drive (`C:`) is one letter.
_RCLONE_REMOTE = re.compile(r"^([A-Za-z0-9_.-]{2,}):(?!//)")


def cli_write(command: Command) -> CliWrite | None:
    """Where this command sends data through a signed-in CLI, or None."""
    handler = _HANDLERS.get(command.command_name)
    return handler(command) if handler else None


def _flag_value(command: Command, names: frozenset[str]) -> str | None:
    """The value of the first of `names` (`-X POST`, `--method=POST`)."""
    argv = command.argv
    for i, token in enumerate(argv):
        if token in names and i + 1 < len(argv):
            return argv[i + 1]
        name, eq, value = token.partition("=")
        if eq and name in names:
            return value
    return None


def _operands(command: Command) -> tuple[str, ...]:
    return BaseMatcher.operands_from_subcommand(command)


def _pair_writes(operands: tuple[str, ...], table: dict) -> bool:
    return len(operands) >= 2 and operands[1] in table.get(operands[0], ())


def _api_write(command: Command, operands: tuple[str, ...]) -> bool:
    method = (_flag_value(command, _API_METHOD) or "").upper()
    if method in _WRITE_METHODS:
        return True
    if method in ("GET", "HEAD"):
        return False          # fields become the query string
    if not command.flags & _API_FIELDS:
        return False
    if "graphql" in operands[1:]:
        # A GraphQL query is a POST that reads; only a mutation writes. A body
        # read from a file (--input) cannot be checked, so it counts.
        return "--input" in command.flags or any(_MUTATION.search(word) for word in command.argv)
    return True


def _api_target(operands: tuple[str, ...]) -> str | None:
    return next((word for word in operands[1:] if "/" in word or word == "graphql"), None)


def _git_forge(command: Command, default_host: str, writes: dict, method: str) -> CliWrite | None:
    operands = _operands(command)
    if not operands:
        return None
    host = _flag_value(command, frozenset({"--hostname"})) or default_host
    if operands[0] == "api":
        if not _api_write(command, operands):
            return None
        return CliWrite(_api_target(operands), host, method, network_of(host))
    if _pair_writes(operands, writes):
        return CliWrite(" ".join(operands[:2]), host, method, network_of(host))
    return None


def _gh(command: Command) -> CliWrite | None:
    return _git_forge(command, "github.com", _GH_WRITES, "gh")


def _glab(command: Command) -> CliWrite | None:
    return _git_forge(command, "gitlab.com", _GLAB_WRITES, "glab")


def _az(command: Command) -> CliWrite | None:
    """`az storage blob|file|fs ... upload|upload-batch|sync`."""
    operands = _operands(command)
    if len(operands) < 3 or operands[0] != "storage" or not set(operands[1:4]) & _AZ_UPLOADS:
        return None
    account = _flag_value(command, frozenset({"--account-name"}))
    service = "file" if operands[1] == "file" else "blob"
    host = f"{account}.{service}.core.windows.net" if account else None
    return CliWrite(host or "Azure storage", host, "az", "public")


def _azcopy(command: Command) -> CliWrite | None:
    """`azcopy copy|cp|sync LOCAL https://account.blob.core.windows.net/...`."""
    operands = _operands(command)
    if len(operands) < 3 or operands[0] not in ("copy", "cp", "sync"):
        return None
    destination = operands[-1]
    if not destination.lower().startswith("https://") or any(
            word.lower().startswith("https://") for word in operands[1:-1]):
        return None
    host = destination.split("/")[2] or None
    return CliWrite(destination, host, "azcopy", network_of(host))


def _rclone(command: Command) -> CliWrite | None:
    """`rclone copy|sync|move LOCAL remote:path`, `rclone rcat remote:path` (standard input)."""
    operands = _operands(command)
    if not operands:
        return None
    if operands[0] == "rcat":
        destination = operands[1] if len(operands) > 1 else ""
    elif operands[0] in _RCLONE_SENDS and len(operands) >= 3:
        destination = operands[-1]
        if any(_RCLONE_REMOTE.match(word) for word in operands[1:-1]):
            return None       # from a remote: a download or a copy between remotes
    else:
        return None
    remote = _RCLONE_REMOTE.match(destination)
    if not remote:
        return None
    return CliWrite(destination, remote.group(1), "rclone", "public")


def _slack(command: Command) -> CliWrite | None:
    if _pair_writes(_operands(command), _SLACK_WRITES):
        return CliWrite(" ".join(_operands(command)[:2]), "slack.com", "slack", "public")
    return None


def _jira(command: Command) -> CliWrite | None:
    operands = _operands(command)
    if _pair_writes(operands, _TRACKER_WRITES):
        return CliWrite(" ".join(operands[:2]), None, "jira", "public")
    if operands and operands[0] in _GO_JIRA_WRITES:
        return CliWrite(operands[0], None, "jira", "public")
    return None


def _linear(command: Command) -> CliWrite | None:
    operands = _operands(command)
    if _pair_writes(operands, _TRACKER_WRITES):
        return CliWrite(" ".join(operands[:2]), "linear.app", "linear", "public")
    return None


_HANDLERS = {
    "gh": _gh,
    "glab": _glab,
    "az": _az,
    "azcopy": _azcopy,
    "rclone": _rclone,
    "slack": _slack,
    "jira": _jira,
    "linear": _linear,
}
