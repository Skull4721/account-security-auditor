"""Find and redact secrets that admins leave in the AD Description field.

Every authenticated user in the domain can read ``description``, so a note like
``Temp pw: Welcome2024!`` hands that password to anyone with a login.

Detection is a keyword followed by a value. To keep false positives down
("Password never expires per IT policy"), the value must either follow an
explicit ``:`` or ``=``, or look like a credential (contain a digit or symbol).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

REDACTED = "[REDACTED]"

_KEYWORDS = (
    r"passwords?|passwd|pass|pwd|pw|p/w|passcode|pin|secret|"
    r"api[ _-]?key|token|creds?|credentials?|kennwort|contrase(?:n|ñ)a|mot de passe"
)
# keyword, optional filler words, a separator, then the candidate value.
_SECRET_RE = re.compile(
    rf"(?P<key>\b(?:{_KEYWORDS}))\b"
    r"(?P<sep>\s*(?:[:=]|\bis\b|-|\s)\s*(?:(?:is|was|set to|now)\s+)?)"
    r"(?P<value>[^\s,;]+)",
    re.IGNORECASE,
)
_LOOKS_LIKE_CREDENTIAL = re.compile(r"[\d\W_]")
_LOOKS_LIKE_DATE_OR_TICKET = re.compile(r"^(?:\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}|#\d+)[.!?]?$")
_STOP_WORDS = {
    "never",
    "expires",
    "expire",
    "reset",
    "required",
    "change",
    "changed",
    "policy",
    "the",
    "a",
    "an",
    "for",
    "in",
    "on",
    "of",
    "to",
    "and",
    "or",
    "manager",
    "vault",
    "keeper",
    "stored",
    "rotated",
    "expired",
    "not",
    "per",
    "see",
    "via",
}


@dataclass(frozen=True)
class SecretMatch:
    keyword: str
    start: int
    end: int


def find_secrets(text: str) -> list[SecretMatch]:
    """Return the spans of secret values in ``text``."""
    matches: list[SecretMatch] = []
    for m in _SECRET_RE.finditer(text or ""):
        value = m.group("value")
        explicit = any(ch in m.group("sep") for ch in ":=")
        if value.lower().strip(".!?") in _STOP_WORDS:
            continue
        if not explicit and not _LOOKS_LIKE_CREDENTIAL.search(value):
            continue
        if not explicit and _LOOKS_LIKE_DATE_OR_TICKET.match(value):
            continue
        if len(value) < 3:
            continue
        matches.append(SecretMatch(keyword=m.group("key"), start=m.start("value"), end=m.end("value")))
    return matches


def contains_secret(text: str) -> bool:
    return bool(find_secrets(text))


def redact(text: str) -> str:
    """Replace each detected secret value with ``[REDACTED]``, keeping the keyword for context."""
    if not text:
        return text
    out: list[str] = []
    cursor = 0
    for match in find_secrets(text):
        out.append(text[cursor : match.start])
        out.append(REDACTED)
        cursor = match.end
    out.append(text[cursor:])
    return "".join(out)
