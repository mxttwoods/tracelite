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

# (name, substring hints, pattern). A pattern only runs when one of its hints appears in the
# lowercased text, which keeps redaction fast on large tool outputs.
PATTERNS = [
    ("private-key", ("private key",), re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("anthropic-key", ("sk-ant-",), re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai-key", ("sk-",), re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")),
    ("aws-access-key", ("akia", "asia"), re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", ("gh", "github_pat_"), re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("slack-token", ("xox",), re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("google-key", ("aiza",), re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("jwt", ("eyj",), re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("bearer", ("bearer",), re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{16,}")),
    ("url-credentials", ("@",), re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)")),
]
# KEY=value style assignments where the key names a secret and the value looks random.
ASSIGNMENT = re.compile(
    r"(?i)(api[_-]?key|secret|token|passw(?:or)?d|access[_-]?key|private[_-]?key)([A-Za-z0-9_]*)"
    r"(\s*[:=]\s*['\"]?)([^\s'\"]{12,})"
)
ASSIGNMENT_HINTS = ("key", "secret", "token", "passw")


def _assignment(m: "re.Match[str]") -> str:
    value = m.group(4)
    if any(c.isdigit() for c in value) and any(c.isalpha() for c in value):
        return f"{m.group(1)}{m.group(2)}{m.group(3)}[REDACTED]"
    return m.group(0)


def redact_secrets(text: str) -> str:
    low = text.lower()
    for name, hints, pattern in PATTERNS:
        if any(h in low for h in hints):
            text = pattern.sub(f"[REDACTED:{name}]", text)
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
