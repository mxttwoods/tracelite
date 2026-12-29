"""Red-team tests for tracelite v0.1.0.

Each test asserts the safe/correct behavior. On this release they fail, which
is the point: a failure is a confirmed bug. Do not skip these tests.
"""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from tracelite import db, redact, server

POLICY = redact.Policy("redacted", 8000)


class RedactionRedteamTest(unittest.TestCase):
    def test_rt01_json_quoted_password_and_api_key_are_redacted(self):
        password = "FAKE_TEST_PW_abc123"
        api_key = "abcd1234efgh5678"
        samples = [
            '{"password":"%s"}' % password,
            '{"api_key": "%s"}' % api_key,
            '"password":"%s"' % password,
        ]
        for text in samples:
            out = redact.redact_secrets(text)
            self.assertNotIn(password, out, text)
            self.assertNotIn(api_key, out, text)

    def test_rt02_truncation_must_not_leave_partial_api_keys(self):
        # Policy truncates first (head 70% + tail 30%), then redacts. A key that
        # straddles the head cut is stored as a prefix the openai pattern no longer matches.
        secret = "sk-" + "B" * 30
        text = "x" * 54 + " " + secret + " " + "y" * 90
        applied = redact.Policy("redacted", 100).apply(text, "input")
        self.assertIsNotNone(applied)
        self.assertNotIn(secret, applied)
        self.assertNotIn("sk-", applied)
        self.assertNotIn("BBBB", applied)
