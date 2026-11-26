"""Mask recognizable credentials without echoing their values."""

import re
from urllib.parse import unquote


REDACTED = "[redacted]"
_WORD_START = r"(?<![A-Za-z0-9_])"
_TOKEN = r"[^\s\"'\\,;{}\[\]<>]+"
_ASSIGNMENT = re.compile(
    rf"""({_WORD_START}(?:(?:x[-_]?(?:goog[-_]?)?)?api[-_]?key|(?:proxy[-_])?authorization|"""
    r"""(?:access|refresh|auth)[-_]?token|(?:app|client)[-_]?secret|password|token)\b"""
    r"""(?P<name_quote>\\?["'])?[ \t]*[:=][ \t]*)"""
    r"""(?:(?P<quote>\\?["'])(?:\\.|[^\r\n\\])*?(?:(?P<end_quote>(?P=quote))|(?=[\r\n]|\Z))"""
    rf"|(?:(?:Bearer|Basic)[ \t]+)?{_TOKEN})",
    re.IGNORECASE,
)
_BEARER = re.compile(rf"({_WORD_START}Bearer[ \t]+){_TOKEN}", re.IGNORECASE)
_PREFIXED = re.compile(
    rf"{_WORD_START}(?:sk-|rk-|AIza|AKIA|ghp_|github_pat_|xox[baprs]-|IDPRO-|INFER-PRO-){_TOKEN}",
    re.IGNORECASE,
)
_URL_USERINFO = re.compile(r"(\bhttps?://)[^/\s@]+@", re.IGNORECASE)


def _mask_assignment(match: re.Match) -> str:
    quote = match["quote"] or match["name_quote"] or ""
    end = "" if match["quote"] and not match["end_quote"] else quote
    return f"{match[1]}{quote}{REDACTED}{end}"


def redact_secrets(text: str) -> str:
    """Redact marked credentials and common key prefixes, preserving JSON quotes."""
    text = _ASSIGNMENT.sub(_mask_assignment, text)
    text = _BEARER.sub(rf"\g<1>{REDACTED}", text)
    text = _URL_USERINFO.sub(rf"\g<1>{REDACTED}@", text)
    return _PREFIXED.sub(REDACTED, text)


def contains_secrets(text: str) -> bool:
    """Recognize marked secrets in ordinary or URL-encoded text."""
    decoded = unquote(text)
    return redact_secrets(text) != text or redact_secrets(decoded) != decoded
