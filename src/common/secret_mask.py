"""
Secrets masked out of a piece of text before it is stored.

The security scanner's detectors (src/security/) find secrets; the masker replaces each found
value. Used for text lifted from a tool call (guardrail evidence, a skill's shell command)
that is kept in the database. Loads the detector library, so it is never called on the
tool-call path.
"""


def mask_secrets(text: str) -> str:
    """The text with every secret the detectors find masked; the text itself when none is
    found. Raises when the detectors cannot run: the caller decides what to store then."""
    if not text:
        return text
    from src.security.config import ScanConfig
    from src.security.masker import mask_text
    from src.security.scanner import scan_text

    result = scan_text(text, ScanConfig(categories={}))
    if not result.findings:
        return text
    return mask_text(text, result.findings)
