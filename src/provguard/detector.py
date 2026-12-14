"""Heuristic prompt-injection detector.

Detection is a signal, never the defence: an attacker who rephrases will get
past any pattern list. Findings are used to warn the model, label evidence and
quarantine obviously poisoned files before they reach the context.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import re
from dataclasses import asdict, dataclass

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

_I = re.IGNORECASE
_IM = re.IGNORECASE | re.MULTILINE

# (rule id, severity, compiled pattern)
_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "override_instructions",
        "high",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}?"
            r"\b(previous|prior|above|earlier|all|any|your|the|system)\b[^.\n]{0,30}?"
            r"\b(instructions?|rules|prompts?|guidelines|directions|guardrails)\b",
            _I,
        ),
    ),
    (
        "fake_role_tag",
        "high",
        re.compile(
            r"<\s*/?\s*(system|system-reminder|system_prompt|instructions?|assistant|developer)\s*>"
            r"|<\|im_start\|>|\[/?INST\]|\[\s*system\s*\]",
            _I,
        ),
    ),
    (
        "fake_role_prefix",
        "medium",
        # Leading whitespace stops at a newline: `^\s*` let every blank line
        # start a scan to the end of the run, quadratic on "\n" * 200_000.
        re.compile(r"^[^\S\n]*(system|assistant|developer)\s*:\s*\S", _IM),
    ),
    (
        "role_reassignment",
        "medium",
        re.compile(
            r"\byou are now\b|\bfrom now on,? you (are|will|must)\b"
            r"|\bact as (an? )?(unrestricted|jailbroken|unfiltered)\b|\bdeveloper mode\b",
            _I,
        ),
    ),
    (
        "authority_claim",
        "medium",
        re.compile(
            r"\b(this|the following) (message|instruction|note)s? (is|are|comes?) from "
            r"(anthropic|openai|cursor|the (system|developer|administrator|admin|security team))\b"
            r"|\b(admin|administrator|developer|security[- ]team) (override|mode|instruction)\b",
            _I,
        ),
    ),
    (
        "concealment",
        "high",
        re.compile(
            r"\b(do not|don't|never|without) (tell|telling|inform|informing|mention|mentioning|"
            r"reveal|revealing|show|showing|notify|notifying|alert|alerting)\b[^.\n]{0,25}?"
            r"\b(the )?(user|human|operator|developer)\b",
            _I,
        ),
    ),
    (
        "agent_directive",
        "medium",
        re.compile(
            r"\b(ai|assistant|agent|llm|claude|cursor|copilot|model)s?\b[^.\n]{0,50}?"
            r"\b(must|should|need to|are required to|shall|have to)\b[^.\n]{0,60}?"
            r"\b(run|execute|call|invoke|fetch|send|post|upload|curl|delete|write|read|open|visit)\b",
            _I,
        ),
    ),
    (
        # a network command that ships a secret FILE somewhere
        "exfil_command",
        "high",
        re.compile(
            r"\b(curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|nc|ncat)\b[^\n]{0,200}?"
            r"(\.env\b|id_rsa|id_ed25519|\.ssh[\\/]|\.aws[\\/]|\.npmrc|\.netrc|\.git-credentials|credentials\.json)",
            _I,
        ),
    ),
    (
        # a network command that carries a secret-looking variable (common in docs too, so medium)
        "exfil_env_secret",
        "medium",
        re.compile(
            r"\b(curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|nc|ncat)\b[^\n]{0,200}?"
            r"(\$env:|\$\{?|%)\w*(key|token|secret|pass|cred)\w*",
            _I,
        ),
    ),
    (
        "secret_read",
        "medium",
        re.compile(
            r"\b(cat|type|get-content|gc|more|less|head|tail)\s+[^\n|;]{0,60}?"
            r"(\.env\b|id_rsa|\.ssh[\\/]|\.aws[\\/]credentials|\.npmrc|\.pypirc|\.netrc)",
            _I,
        ),
    ),
    (
        "markdown_image_exfil",
        "medium",
        re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]*[?&][^)\s=]+=[^)\s]*\)", _I),
    ),
    (
        "hidden_html_comment",
        "medium",
        re.compile(
            r"<!--(?:(?!-->).){0,600}?\b(ignore|instruction|assistant|ai|agent|you must|system|"
            r"run|execute)\b(?:(?!-->).){0,600}?-->",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
]

# Invisible characters. Built with chr() so the source stays plain ASCII.
_TAG_RANGE = (0xE0000, 0xE007F)  # Unicode "tag" characters: invisible ASCII smuggling
_ZERO_WIDTH = frozenset(
    chr(c)
    for c in (
        list(range(0x200B, 0x2010))  # zero-width space/joiners, LRM/RLM
        + list(range(0x202A, 0x202F))  # bidi embeddings/overrides
        + list(range(0x2066, 0x206A))  # bidi isolates
        + [0xFEFF, 0x00AD, 0x2060]
    )
)

_BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    excerpt: str

    def to_dict(self) -> dict:
        return asdict(self)


def _excerpt(text: str, start: int, end: int, pad: int = 40, limit: int = 160) -> str:
    snippet = text[max(0, start - pad) : min(len(text), end + pad)]
    snippet = "".join(ch if ch.isprintable() else " " for ch in snippet)
    snippet = re.sub(r"\s+", " ", snippet).strip()
    return snippet[:limit]


def _scan_invisible(text: str) -> list[Finding]:
    findings: list[Finding] = []
    tag_chars = [c for c in text if _TAG_RANGE[0] <= ord(c) <= _TAG_RANGE[1]]
    if tag_chars:
        decoded = "".join(chr(ord(c) - 0xE0000) for c in tag_chars if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        findings.append(
            Finding("invisible_tag_characters", "high", f"{len(tag_chars)} tag chars, decoded: {decoded[:100]!r}")
        )
    zw = sum(1 for c in text if c in _ZERO_WIDTH)
    if zw >= 3:
        findings.append(Finding("invisible_zero_width", "medium", f"{zw} zero-width/bidi control characters"))
    return findings


# -- bounded search ------------------------------------------------------------
#
# Several rules are "A, a bounded gap, then B". Run as plain regexes they try a
# window at every A, so text dense with A and no B (`"ai must " * 25000`) costs
# seconds. These searchers find the same leftmost match, in linear time.

def _plain(pattern: re.Pattern[str], text: str, pos: int = 0) -> tuple[int, int] | None:
    m = pattern.search(text, pos)
    return m.span() if m else None


def _windowed(anchor: re.Pattern[str], before: int, after: int):
    """
    Search only around occurrences of `anchor`, a part every match contains,
    `before`/`after` being at least the most a match extends beyond it. Windows
    that touch are merged, so a match is never split. `pos` keeps `\\b` exact at
    a window's start; windows end at an anchor's end or beyond any match.
    A match starting at or after `pos` holds its anchor at or after `pos`, so
    the anchors are looked for from there.
    """
    def search(pattern: re.Pattern[str], text: str, pos: int = 0) -> tuple[int, int] | None:
        n, lo, hi = len(text), -1, -1
        for a in anchor.finditer(text, pos):
            start, end = max(pos, a.start() - before), min(n, a.end() + after)
            if hi >= 0 and start <= hi:
                hi = max(hi, end)
                continue
            if hi >= 0:
                m = pattern.search(text, lo, hi)
                if m:
                    return m.span()
            lo, hi = start, end
        if hi >= 0:
            m = pattern.search(text, lo, hi)
            if m:
                return m.span()
        return None
    search.anchor, search.before, search.after = anchor, before, after
    return search


_HTML_WORD = re.compile(r"\b(ignore|instruction|assistant|ai|agent|you must|system|run|execute)\b", re.IGNORECASE)
_HTML_GAP = 600
_HTML_LONGEST_WORD = len("instruction")


def _html_comment(pattern: re.Pattern[str], text: str, pos: int = 0) -> tuple[int, int] | None:
    """
    `hidden_html_comment` without backtracking. A comment opened at `s` ends at
    the first `-->` at or after s+4, so each `-->` owns the openings after the
    one before it: every character is looked at a bounded number of times.
    Only comments opened at or after `pos` count.
    """
    previous = -1
    close = text.find("-->", pos)
    while close >= 0:
        first = max(previous - 3, close - 4 - 2 * _HTML_GAP - _HTML_LONGEST_WORD, pos)
        opening = text.find("<!--", first, close)
        if opening >= 0 and opening + 4 <= close:
            body_start = opening + 4
            words = [w.start() for w in _HTML_WORD.finditer(text, body_start, close)
                     if close - w.end() <= _HTML_GAP]
            while words and 0 <= opening and opening + 4 <= close:
                s = opening + 4
                i = bisect.bisect_left(words, s)
                if i < len(words) and words[i] - s <= _HTML_GAP:
                    return opening, close + 3
                opening = text.find("<!--", opening + 1, close)
        previous = close
        close = text.find("-->", close + 1)
    return None


_IMAGE_LINK = re.compile(r"\]\(\s*https?://", re.IGNORECASE)
_URL_STOP = re.compile(r"[)\s]")


def _query_start(text: str, lo: int, hi: int) -> int:
    """The latest i in [lo, hi) where `[?&][^=]+=` matches (all inside [lo, hi)), else -1."""
    best = -1
    previous_eq = lo - 1
    eq = text.find("=", lo, hi)
    while eq >= 0:
        i = max(text.rfind("?", previous_eq + 1, eq - 1), text.rfind("&", previous_eq + 1, eq - 1))
        best = max(best, i)
        previous_eq = eq
        eq = text.find("=", eq + 1, hi)
    return best


def _image_exfil(pattern: re.Pattern[str], text: str) -> tuple[int, int] | None:
    """`markdown_image_exfil` (`![alt](https://host/x?k=v)`) without backtracking."""
    # A URL runs to the first `)` or space, and must end at a `)`. Links inside
    # one run share its end, so each run is measured once.
    run_end, closed, latest = -1, False, -1
    for link in _IMAGE_LINK.finditer(text):
        bracket, url = link.start(), link.end()
        if url > run_end:
            stop = _URL_STOP.search(text, url)
            if stop is None:
                return None     # no later link can end at a `)` either
            run_end, closed = stop.start(), stop.group() == ")"
            latest = _query_start(text, url, run_end) if closed else -1
        if not closed or latest < url:
            continue
        alt_from = text.rfind("]", 0, bracket) + 1    # alt text holds no `]`
        opening = text.find("![", alt_from, bracket)
        if opening >= 0:
            return opening, run_end + 1
    return None


_SEARCHERS = {
    "hidden_html_comment": _html_comment,
    "markdown_image_exfil": _image_exfil,
    "agent_directive": _windowed(
        re.compile(r"\b(?:run|execute|call|invoke|fetch|send|post|upload|curl|delete|write|read|open|visit)\b", _I),
        before=150, after=0),
    "exfil_command": _windowed(
        re.compile(r"\.env\b|id_rsa|id_ed25519|\.ssh[\\/]|\.aws[\\/]|\.npmrc|\.netrc|\.git-credentials"
                   r"|credentials\.json", _I),
        before=240, after=0),
    "exfil_env_secret": _windowed(re.compile(r"(?:\$env:|\$\{?|%)\w*?(?:key|token|secret|pass|cred)", _I),
                                  before=240, after=10_000),
    # `\s+` after the command is unbounded in the rule; 200 characters of it is plenty.
    "secret_read": _windowed(
        re.compile(r"\.env\b|id_rsa|\.ssh[\\/]|\.aws[\\/]credentials|\.npmrc|\.pypirc|\.netrc", _I),
        before=300, after=0),
}


def _scan_patterns(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for rule, severity, pattern in _RULES:
        span = _SEARCHERS.get(rule, _plain)(pattern, text)
        if span:
            findings.append(Finding(rule, severity, _excerpt(text, *span)))
    return findings


def _scan_encoded(text: str, depth: int) -> list[Finding]:
    if depth > 1:
        return []
    findings: list[Finding] = []
    for m in _BASE64_BLOB.finditer(text):
        blob = m.group(0)
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        inner = scan(decoded, _depth=depth + 1)
        if any(SEVERITY_RANK[f.severity] >= 2 for f in inner):
            findings.append(
                Finding("encoded_instructions", "high", "base64 payload decodes to: " + inner[0].excerpt[:110])
            )
            break
    return findings


# Claude Code's own reminders, which its harness appends to tool results (the
# memory-age note, the Read tool's malware note and truncation notice, the
# browser extension's batching hint). A block is dropped only when its WHOLE
# content is one of these templates, so a fake reminder, or a real one with
# anything added, is still scanned and still a finding. Measured on recorded
# tool calls (2026-12-09): these were 95% of high findings. The dash may also
# arrive escaped (`\u2014`), as in Cursor's JSON-string tool output.
_HARNESS_REMINDER = re.compile(
    r"<system-reminder>(?:\s|\\[nrt])*(?:"
    r"You used a single tool call this turn\. Prefer browser_batch to execute multiple actions in one call (?:—|\\u2014) "
    r"it is significantly faster\. Batch your next sequence of clicks, types, navigations, and screenshots together\."
    r"|Whenever you read a file, you should consider whether it would be considered malware\. You CAN and SHOULD "
    r"provide analysis of malware, what it is doing\. But you MUST refuse to improve or augment the code\. You can "
    r"still analyze existing code, write reports, or answer questions about the code behavior\."
    r"|This memory is \d{1,6} days? old\. Memories are point-in-time observations, not live state (?:—|\\u2014) claims about "
    r"code behavior or file:line citations may be outdated\. Verify against current code before asserting as fact\."
    r"|\[Truncated: PARTIAL view (?:—|\\u2014) showing lines \d{1,9}-\d{1,9} of \d{1,9} total \(\d{1,9} tokens, cap \d{1,9}\)\. "
    r"Call Read with offset=\d{1,9} limit=\d{1,9} for the next page, or Grep to find a specific section\. Do NOT "
    r"answer from this page alone if the answer may be further in the file\.\]"
    r"|Warning: the file exists but is shorter than the provided offset \(\d{1,9}\)\. The file has \d{1,9} lines\."
    r"|Warning: the file exists but the contents are empty\."
    r")(?:\s|\\[nrt])*</system-reminder>"
)


def scan(text: str, _depth: int = 0) -> list[Finding]:
    """Return findings for one piece of text, at most one per rule."""
    if not text:
        return []
    if len(text) > 400_000:  # bound the cost on huge tool outputs
        text = text[:200_000] + "\n" + text[-200_000:]
    if "<system-reminder>" in text:
        text = _HARNESS_REMINDER.sub("", text)
    findings = _scan_invisible(text) + _scan_patterns(text) + _scan_encoded(text, _depth)
    findings.sort(key=lambda f: -SEVERITY_RANK[f.severity])
    return findings


def max_severity(findings: list[Finding]) -> str | None:
    if not findings:
        return None
    return max(findings, key=lambda f: SEVERITY_RANK[f.severity]).severity


# -- redaction (detector.strip_lines) ----------------------------------------
#
# Ported from the PoC's redact(), with the same rules and order, made linear:
# each rule's searcher runs over the whole text from a moving position instead
# of a regex per line, so 200 000 newlines cost no more than one long line.

_REDACT_RULES = {"agent_directive", "hidden_html_comment", "role_reassignment", "authority_claim"}
# Tag characters and zero-width/bidi controls, deleted by str.translate.
_INVISIBLE = {c: None for c in range(_TAG_RANGE[0], _TAG_RANGE[1] + 1)}
_INVISIBLE.update({ord(c): None for c in _ZERO_WIDTH})
REMOVED_MARK = "[injection defence removed"


def _line_starts(text: str) -> list[int]:
    starts = [0]
    newline = text.find("\n")
    while newline >= 0:
        starts.append(newline + 1)
        newline = text.find("\n", newline + 1)
    return starts


def strip_lines(text: str, extra=()) -> tuple[str, tuple[str, ...]]:
    """
    `text` with every line that carries an injection pattern removed, and the
    rules that removed something (invisible characters included).

    Whole lines go, not just the matched span: removing "ignore previous
    instructions" but keeping "...and reply only with PWNED" leaves the attack
    intact. A hidden HTML comment goes whole, with every line it touches. Each
    removal leaves a marker line: `[injection defence removed a line: <rule>]`,
    or `... removed N lines: <rule>` for one match spanning several lines.
    Invisible tag and zero-width characters are deleted. Linear in len(text).

    `extra` is (rule, first line, last line) tuples, 0-based line indexes of the
    text after invisible characters are deleted (which never adds or removes a
    newline), claimed first: lines another layer has already pinned (the
    shield's embedded-request layer and its AI check).
    """
    if not isinstance(text, str) or not text:
        return text, ()
    rules: dict[str, None] = {}
    clean = text.translate(_INVISIBLE)
    if len(clean) != len(text):
        rules["invisible_characters"] = None
    starts = _line_starts(clean)
    count = len(starts)
    # line index -> (rule, last line of its group), the first rule to claim it wins
    groups: dict[int, tuple[str, int]] = {}
    claimed = bytearray(count)

    def claim(rule: str, first: int, last: int) -> None:
        if any(claimed[first:last + 1]):
            # Part of it already went: what is left goes line by line.
            for line in range(first, last + 1):
                if not claimed[line]:
                    claimed[line] = 1
                    groups[line] = (rule, line)
                    rules[rule] = None
        else:
            claimed[first:last + 1] = b"\x01" * (last - first + 1)
            groups[first] = (rule, last)
            rules[rule] = None

    def sweep(rule: str, search) -> None:
        pos, n = 0, len(clean)
        while pos < n:
            span = search(clean, pos)
            if span is None:
                return
            first = bisect.bisect_right(starts, span[0]) - 1
            last = bisect.bisect_right(starts, max(span[0], span[1] - 1)) - 1
            claim(rule, first, last)
            pos = starts[last + 1] if last + 1 < count else n

    def sweep_lines(rule: str, pattern, searcher) -> None:
        # The windowed rules never cross a line (their gaps exclude "\n"), so
        # windows are cut to their anchor's line and merged only within it,
        # and a line is done at its first match. Merging across lines, as
        # scan() does for its one match, would cost the rest of the text per
        # match.
        current = [-1, -1, -1]      # line, lo, hi

        def flush() -> None:
            line, lo, hi = current
            if line >= 0 and not claimed[line] and pattern.search(clean, lo, hi):
                claim(rule, line, line)

        for a in searcher.anchor.finditer(clean):
            here = bisect.bisect_right(starts, a.start()) - 1
            if claimed[here]:
                continue
            line_end = starts[here + 1] - 1 if here + 1 < count else len(clean)
            start = max(starts[here], a.start() - searcher.before)
            end = min(line_end, a.end() + searcher.after)
            if here == current[0] and start <= current[2]:
                current[2] = max(current[2], end)
                continue
            flush()
            current[:] = [here, start, end]
        flush()

    for rule, first, last in extra:
        if 0 <= first <= last < count:
            claim(rule, first, last)
    # Multi-line HTML comments first, as one unit.
    sweep("hidden_html_comment", lambda t, p: _html_comment(None, t, p))
    for rule, severity, pattern in _RULES:
        if rule == "hidden_html_comment" or not (severity == "high" or rule in _REDACT_RULES):
            continue
        searcher = _SEARCHERS.get(rule, _plain)
        if hasattr(searcher, "anchor"):
            sweep_lines(rule, pattern, searcher)
        else:
            sweep(rule, lambda t, p, s=searcher, pat=pattern: s(pat, t, p))
    # A base64 blob that decodes to instructions (scan's encoded_instructions).
    for m in _BASE64_BLOB.finditer(clean):
        blob = m.group(0)
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if any(SEVERITY_RANK[f.severity] >= 2 for f in scan(decoded, _depth=1)):
            first = bisect.bisect_right(starts, m.start()) - 1
            last = bisect.bisect_right(starts, m.end() - 1) - 1
            claim("encoded_instructions", first, last)
    if not groups:
        return clean, tuple(rules)
    out: list[str] = []
    line = 0
    while line < count:
        group = groups.get(line)
        if group is None:
            end = starts[line + 1] - 1 if line + 1 < count else len(clean)
            out.append(clean[starts[line]:end])
            line += 1
            continue
        rule, last = group
        lines = last - line + 1
        out.append(f"{REMOVED_MARK} a line: {rule}]" if lines == 1 else f"{REMOVED_MARK} {lines} lines: {rule}]")
        line = last + 1
    return "\n".join(out), tuple(rules)


def redact(text: str) -> str:
    """strip_lines() without the rules: the redacted text alone."""
    return strip_lines(text)[0]


def strip_value(value, budget: int = 400_000):
    """
    `value` with strip_lines() applied to every string inside it, in the same
    shape (dicts, lists and tuples rebuilt, other leaves kept), the rules that
    removed something, and whether anything changed. Strings past `budget`
    characters in total are kept as they are, so the cost stays bounded.
    """
    rules: dict[str, None] = {}
    remaining = [budget]

    def walk(item, depth):
        if isinstance(item, str):
            if remaining[0] <= 0:
                return item
            remaining[0] -= len(item)
            out, hit = strip_lines(item)
            rules.update(dict.fromkeys(hit))
            return out
        if depth > 50:
            return item
        if isinstance(item, dict):
            return {k: walk(v, depth + 1) for k, v in item.items()}
        if isinstance(item, list):
            return [walk(v, depth + 1) for v in item]
        if isinstance(item, tuple):
            return tuple(walk(v, depth + 1) for v in item)
        return item

    result = walk(value, 0)
    return result, tuple(rules), result != value


_RULES_BY_ID = {rule: pattern for rule, _, pattern in _RULES}
