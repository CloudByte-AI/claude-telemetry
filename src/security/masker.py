"""
Text masker - replaces detected secret values with [REDACTED:LABEL] tags.
Processes longest matches first to avoid partial replacement issues.
Idempotent: already-redacted placeholders are never double-redacted, and text
inside a placeholder is never replaced, so a masked text scans clean.
"""

import re

from src.security.detectors.base import Finding

# The tag mask_text writes. Text inside one is the masker's own, never a finding
# (the scanner skips it too), so a sanitized prompt sent again is not blocked.
PLACEHOLDER = re.compile(r"\[REDACTED:[A-Za-z0-9_]*\]")

# Finding.type of a keyword-blocklist match (src/security/scanner.py), and its tag. The tag
# names no keyword: the sanitized prompt is sent on, and the blocked word must not go with it.
# The finding's label still names the keyword, for the record.
KEYWORD_TYPE = "Keyword"
KEYWORD_TAG = "[REDACTED:KEYWORD]"


def keyword_pattern(keyword: str) -> "re.Pattern[str]":
    """
    Every occurrence of a blocklisted keyword, in any case: the scanner finds a
    keyword with it and the masker replaces with it, so what is found is masked.
    An escaped literal, so matching is linear in the text.
    """
    return re.compile(re.escape(keyword), re.IGNORECASE)


def without_placeholders(text: str) -> str:
    """`text` with each placeholder replaced by a space, for checks that must not
    see the masker's own tags."""
    return PLACEHOLDER.sub(" ", text)


def _replace_outside_placeholders(text: str, replace) -> str:
    """`replace` applied to the text between placeholders; placeholders stay as they are."""
    parts, last = [], 0
    for tag in PLACEHOLDER.finditer(text):
        parts.append(replace(text[last:tag.start()]))
        parts.append(tag.group())
        last = tag.end()
    parts.append(replace(text[last:]))
    return "".join(parts)


def mask_text(text: str, findings: list[Finding]) -> str:
    """
    Apply all findings to text, replacing each secret value with its tag. A
    keyword is replaced in any case, as the scanner matches it. Text inside an
    existing placeholder is left alone. Returns the fully masked string.
    """
    if not findings or not text:
        return text

    # Longest secret values first - avoids a short value masking part of a longer one
    ordered = sorted(
        [f for f in findings if f.secret_value],
        key=lambda f: len(f.secret_value),
        reverse=True,
    )

    result = text
    for finding in ordered:
        sv = finding.secret_value
        if sv.startswith("[REDACTED:"):
            continue
        tag = finding.masked_value
        if finding.type == KEYWORD_TYPE:
            pattern = keyword_pattern(sv)
            result = _replace_outside_placeholders(result, lambda part: pattern.sub(lambda _: tag, part))
        elif sv in result:
            result = _replace_outside_placeholders(result, lambda part: part.replace(sv, tag))

    return result
