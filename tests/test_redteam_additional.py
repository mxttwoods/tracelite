"""Additional failing tests from a stopped red-team pass.

These cover bugs reproduced in this run that were not already asserted by
tests/test_redteam.py on the remote branch. Stdlib unittest only.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from tracelite import db, otlp, redact, review, server

POLICY = redact.Policy("redacted", 8000)
FAKE_PW = "FAKE_TEST_PW_abc123"
FAKE_OPENAI = "sk-proj-FAKE_TEST_KEY_abcd1234efgh5678"
ROOT = Path(__file__).resolve().parents[1]


class AdditionalHttpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp()) / "extra.db"
        db.connect(cls.tmp).close()
        server.Handler.db_path = cls.tmp
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.httpd.verbose = False
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def req(self, path, body=None, headers=None):
        data = None if body is None else json.dumps(body).encode()
        h = {"Content-Type": "application/json"} if data is not None else {}
        if headers:
            h.update(headers)
        r = urllib.request.Request(self.base + path, data=data, headers=h)
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_cross_origin_json_ingest_is_rejected(self):
        code, _ = self.req(
            "/api/ingest",
            {"records": [{"type": "trace", "id": "csrf-json", "input": "from-evil", "started_at": 2}]},
            headers={"Origin": "http://evil.example"},
        )
        self.assertIn(code, (400, 403))
        row = db.connect(self.tmp).execute("SELECT input FROM traces WHERE id='csrf-json'").fetchone()
        self.assertIsNone(row)

    def test_cross_origin_annotations_api_is_rejected(self):
        db.ingest(db.connect(self.tmp), [{"type": "trace", "id": "csrf-api", "input": "x", "started_at": 1}], POLICY)
        code, _ = self.req(
            "/api/annotations",
            {"trace_id": "csrf-api", "verdict": "fail", "note": "from-evil"},
            headers={"Origin": "http://evil.example"},
        )
        self.assertIn(code, (400, 403))
        self.assertIsNone(db.latest_annotation(db.connect(self.tmp), "csrf-api"))

    def test_huge_started_at_returns_400_not_500(self):
        code, _ = self.req("/api/ingest", {"records": [{"type": "trace", "id": "ov", "started_at": 10**20}]})
        self.assertEqual(code, 400)

    def test_huge_days_query_returns_400_not_500(self):
        code, body = self.req("/?days=999999999999999999999")
        self.assertEqual(code, 400)
        self.assertNotIn(b"Traceback", body)


class AdditionalRedactionTest(unittest.TestCase):
    def test_cwd_secrets_are_redacted_and_absent_from_markdown_and_otlp(self):
        conn = db.connect(":memory:")
        db.ingest(
            conn,
            [{
                "type": "trace",
                "id": "ex",
                "input": "hello",
                "cwd": f"postgres://user:{FAKE_PW}@db/x",
                "started_at": 1,
                "status": "ok",
            }],
            POLICY,
        )
        cwd = conn.execute("SELECT cwd FROM traces WHERE id='ex'").fetchone()[0]
        self.assertNotIn(FAKE_PW, cwd)
        self.assertNotIn(FAKE_PW, review.transcript(conn, "ex"))
        self.assertNotIn(FAKE_PW, json.dumps(otlp.to_otlp(conn, ["ex"])))

    def test_span_attrs_secrets_are_redacted(self):
        conn = db.connect(":memory:")
        db.ingest(
            conn,
            [{"type": "span", "id": "sa", "trace_id": "t", "kind": "tool", "attrs": {"token": FAKE_PW}, "input": "ok"}],
            POLICY,
        )
        attrs = conn.execute("SELECT attrs FROM spans WHERE id='sa'").fetchone()[0]
        self.assertNotIn(FAKE_PW, attrs)

    def test_session_fields_secrets_are_redacted(self):
        conn = db.connect(":memory:")
        db.ingest(
            conn,
            [{"type": "session", "id": "sess", "name": f"password={FAKE_PW}", "cwd": f"/tmp/{FAKE_OPENAI}"}],
            POLICY,
        )
        row = conn.execute("SELECT name, cwd FROM sessions WHERE id='sess'").fetchone()
        self.assertNotIn(FAKE_PW, row["name"] or "")
        self.assertNotIn(FAKE_OPENAI, row["cwd"] or "")

    def test_annotation_notes_secrets_are_redacted_in_markdown(self):
        conn = db.connect(":memory:")
        db.ingest(conn, [{"type": "trace", "id": "ann", "input": "hi", "started_at": 1}], POLICY)
        db.add_annotation(conn, "ann", "fail", f"leaked password={FAKE_PW} and {FAKE_OPENAI}", ["x"])
        note = db.latest_annotation(conn, "ann")["note"]
        self.assertNotIn(FAKE_PW, note)
        self.assertNotIn(FAKE_OPENAI, note)
        md = review.transcript(conn, "ann")
        self.assertNotIn(FAKE_PW, md)
        self.assertNotIn(FAKE_OPENAI, md)

    def test_openai_key_glued_to_word_char_is_redacted(self):
        self.assertNotIn(FAKE_OPENAI, redact.redact_secrets("A" + FAKE_OPENAI))

    def test_url_encoded_password_assignment_is_redacted(self):
        text = "password%20%3D%20%22FAKE_TEST_PW_abc123%22"
        self.assertNotIn(FAKE_PW, redact.redact_secrets(text))

    def test_null_byte_inside_openai_key_is_redacted(self):
        out = redact.redact_secrets("sk-proj-FAKE_TEST\x00KEY_abcd1234efgh5678")
        self.assertNotIn("FAKE_TEST", out)
        self.assertNotIn("abcd1234efgh5678", out)

    def test_zero_width_space_inside_openai_key_is_redacted(self):
        text = "sk-\u200bproj-FAKE_TEST_KEY_abcd1234efgh5678"
        self.assertNotIn("FAKE_TEST_KEY_abcd1234efgh5678", redact.redact_secrets(text))

    def test_literal_unicode_escape_openai_key_is_redacted(self):
        text = "\\u0073k-proj-FAKE_TEST_KEY_abcd1234efgh5678"
        self.assertNotIn("FAKE_TEST_KEY_abcd1234efgh5678", redact.redact_secrets(text))

    @unittest.expectedFailure
    def test_base64_encoded_password_assignment_is_not_stored_recoverable(self):
        # XFAIL ADD-05 base64: scanning every base64-looking blob would decode ordinary
        # tool output, binary dumps and identifiers, then redact false positives. tracelite
        # stores the captured text; it does not try to recover secrets from arbitrary encodings.
        blob = base64.b64encode(f'password = "{FAKE_PW}"'.encode()).decode()
        conn = db.connect(":memory:")
        db.ingest(conn, [{"type": "trace", "id": "b64", "input": blob, "started_at": 1}], POLICY)
        stored = conn.execute("SELECT input FROM traces WHERE id='b64'").fetchone()[0]
        decoded = base64.b64decode(stored.encode()).decode()
        self.assertNotIn(FAKE_PW, decoded)

    def test_password_value_surviving_in_truncation_tail_is_redacted(self):
        stored = redact.Policy("redacted", 100).apply(("D" * 4000) + f'password = "{FAKE_PW}"', "input")
        self.assertNotIn(FAKE_PW, stored)


class AdditionalIngestAndCliTest(unittest.TestCase):
    def test_late_open_record_does_not_revert_closed_status(self):
        conn = db.connect(":memory:")
        db.ingest(conn, [{"type": "trace", "id": "oo", "ended_at": 9, "status": "ok", "output": "done"}], POLICY)
        db.ingest(conn, [{"type": "trace", "id": "oo", "input": "prompt", "started_at": 1, "status": "running"}], POLICY)
        row = conn.execute("SELECT status, input, output FROM traces WHERE id='oo'").fetchone()
        self.assertEqual(row["status"], "ok")
        self.assertEqual(row["input"], "prompt")
        self.assertEqual(row["output"], "done")

    def test_corrupt_database_exits_cleanly_without_traceback(self):
        cdb = Path(tempfile.mkdtemp()) / "corrupt.db"
        cdb.write_bytes(b"this is not a sqlite database" + b"\x00" * 100)
        env = os.environ.copy()
        env["TRACELITE_DB"] = str(cdb)
        r = subprocess.run(
            [sys.executable, "-m", "tracelite", "insights"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("DatabaseError", r.stderr)


if __name__ == "__main__":
    unittest.main()
