"""Capture policy: what content is kept, secret redaction, and size limits.

TRACELITE_CAPTURE   full | redacted (default) | metadata
TRACELITE_MAX_CHARS per-field limit, default 8000

"metadata" keeps timings, tokens, cost, tool names and statuses, and drops prompts,
responses, tool arguments and tool output. Error messages are kept, redacted and cut
to 300 characters, because they are the main thing you debug from.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from urllib.parse import unquote

# Invisible characters used to split a key so a naive pattern misses it.
_INVISIBLE = dict.fromkeys(map(ord, "\x00\u200b\u200c\u200d\u2060\ufeff"), None)
_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")

# (name, substring hints, pattern). A pattern only runs when one of its hints appears in the
# lowercased text, which keeps redaction fast on large tool outputs.
# Leading word boundaries are omitted so a key glued to a letter ("Ask-proj-...") still matches.
PATTERNS = [
    ("private-key", ("private key",), re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("anthropic-key", ("sk-ant-",), re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai-key", ("sk-",), re.compile(r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")),
    ("stripe-key", ("sk_live_", "sk_test_", "rk_live_", "rk_test_"),
     re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("npm-token", ("npm_",), re.compile(r"npm_[A-Za-z0-9]{20,}")),
    ("aws-access-key", ("akia", "asia"), re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("github-token", ("gh", "github_pat_"), re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("slack-token", ("xox",), re.compile(r"xox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("google-key", ("aiza",), re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("jwt", ("eyj",), re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("bearer", ("bearer",), re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-+/=]{16,}")),
    ("url-credentials", ("@",), re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)")),
]
# KEY=value and JSON "key":"value" assignments where the key names a secret and the value looks random.
ASSIGNMENT = re.compile(
    r"(?i)(?P<keyq>['\"]?)"
    r"(?P<key>api[_-]?key|secret|token|passw(?:or)?d|access[_-]?key|private[_-]?key)"
    r"(?P<keysuf>[A-Za-z0-9_]*)"
    r"(?P=keyq)"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?P<valq>['\"]?)"
    r"(?P<val>[^\s'\"]{12,})"
)
ASSIGNMENT_HINTS = ("key", "secret", "token", "passw")


def _assignment(m: "re.Match[str]") -> str:
    value = m.group("val")
    if any(c.isdigit() for c in value) and any(c.isalpha() for c in value):
        return f"{m.group('keyq')}{m.group('key')}{m.group('keysuf')}{m.group('keyq')}{m.group('sep')}{m.group('valq')}[REDACTED]"
    return m.group(0)


def _normalize(text: str) -> str:
    """Undo cheap obfuscation so the same patterns still see the secret."""
    text = text.translate(_INVISIBLE)
    if "\\u" in text:
        text = _UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)
    if "%" in text:
        text = unquote(text)
    return text


def redact_secrets(text: str) -> str:
    text = _normalize(text)
    low = text.lower()
    for name, hints, pattern in PATTERNS:
        if any(h in low for h in hints):
            text = pattern.sub(f"[REDACTED:{name}]", text)
            low = text.lower()
    if any(h in low for h in ASSIGNMENT_HINTS):
        text = ASSIGNMENT.sub(_assignment, text)
    return text


def truncate(text: str, limit: int) -> str:
    if limit <= 0 or len(text) <= limit:
        return text
    head = int(limit * 0.7)
    tail = limit - head
    return f"{text[:head]}\n…[{len(text) - limit} chars cut]…\n{text[-tail:]}"


@dataclass(frozen=True)
class Policy:
    mode: str = "redacted"
    max_chars: int = 8000

    @classmethod
    def from_env(cls) -> "Policy":
        mode = os.environ.get("TRACELITE_CAPTURE", "redacted").strip().lower()
        if mode not in ("full", "redacted", "metadata"):
            raise ValueError(f"TRACELITE_CAPTURE must be full, redacted or metadata, not {mode!r}")
        return cls(mode=mode, max_chars=int(os.environ.get("TRACELITE_MAX_CHARS", "8000")))

    def apply(self, value: str, field: str = "") -> str | None:
        if not isinstance(value, str):
            value = str(value)
        if self.mode == "metadata":
            if field != "error":
                return None
            # Redact first so a secret that straddles the cut cannot leave a fragment.
            return truncate(redact_secrets(value), 300)
        # Redact before truncating for the same reason: truncation must not split a secret
        # into an unredacted prefix or suffix that then gets stored.
        if self.mode == "redacted":
            value = redact_secrets(value)
        return truncate(value, self.max_chars)
