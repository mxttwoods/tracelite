"""Failing tests for red-team findings on release/v0.1.0.

Each test asserts the safe/correct behavior. They fail on the current code and
should pass once the corresponding bug is fixed. Stdlib unittest only.
"""
from __future__ import annotations

import json
import os
import socket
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


class _ServerCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp()) / "redteam.db"
        db.connect(cls.tmp).close()
        server.Handler.db_path = cls.tmp
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.httpd.verbose = False
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        cls.port = cls.httpd.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def req(self, path, body=None, ctype="application/json", headers=None):
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
        h = {}
        if data is not None:
            h["Content-Type"] = ctype
        if headers:
            h.update(headers)
        r = urllib.request.Request(self.base + path, data=data, headers=h)
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()


class CsrfTest(_ServerCase):
    def test_cross_origin_annotate_is_rejected(self):
        db.ingest(db.connect(self.tmp), [{"type": "trace", "id": "csrf-ann", "input": "x", "started_at": 1}], POLICY)
        code, _ = self.req(
            "/annotate/csrf-ann",
            b"verdict=fail&note=csrf-from-evil&labels=pwned",
            ctype="application/x-www-form-urlencoded",
            headers={"Origin": "http://evil.example", "Referer": "http://evil.example/"},
        )
        self.assertIn(code, (400, 403))
        ann = db.latest_annotation(db.connect(self.tmp), "csrf-ann")
        self.assertIsNone(ann)

    def test_cross_origin_ingest_is_rejected(self):
        code, _ = self.req(
            "/api/ingest",
            {"records": [{"type": "trace", "id": "csrf-ingest", "input": "from-evil", "started_at": 2}]},
            headers={"Origin": "http://evil.example"},
        )
        self.assertIn(code, (400, 403))
        row = db.connect(self.tmp).execute("SELECT input FROM traces WHERE id='csrf-ingest'").fetchone()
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


class HostHeaderTest(_ServerCase):
    def test_foreign_host_header_cannot_read_traces(self):
        db.ingest(
            db.connect(self.tmp),
            [{"type": "trace", "id": "secret-run", "input": "TOPSECRETPROMPT", "started_at": 4}],
            POLICY,
        )
        code, body = self.req("/trace/secret-run", headers={"Host": "attacker.test"})
        self.assertIn(code, (400, 403))
        self.assertNotIn(b"TOPSECRETPROMPT", body)


class TruncationRedactionTest(unittest.TestCase):
    def test_password_split_across_truncation_tail_is_redacted(self):
        policy = redact.Policy("redacted", 100)
        text = ("D" * 4000) + f'password = "{FAKE_PW}"'
        stored = policy.apply(text, "input")
        self.assertNotIn(FAKE_PW, stored)

    def test_openai_key_split_across_truncation_tail_is_redacted(self):
        policy = redact.Policy("redacted", 8000)
        tail = 8000 - int(8000 * 0.7)
        rest = FAKE_OPENAI[3:]
        filler_after = "H" * (tail - len(rest))
        text = ("I" * 9000) + "sk-" + rest + filler_after
        stored = policy.apply(text, "input")
        self.assertNotIn(rest, stored)
        self.assertNotIn(FAKE_OPENAI, stored)


class UnredactedFieldsTest(unittest.TestCase):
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
        md = review.transcript(conn, "ex")
        self.assertNotIn(FAKE_PW, md)
        payload = json.dumps(otlp.to_otlp(conn, ["ex"]))
        self.assertNotIn(FAKE_PW, payload)

    def test_span_attrs_secrets_are_redacted(self):
        conn = db.connect(":memory:")
        db.ingest(
            conn,
            [{
                "type": "span",
                "id": "sa",
                "trace_id": "t",
                "kind": "tool",
                "attrs": {"token": FAKE_PW},
                "input": "ok",
            }],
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


class RedactionBypassTest(unittest.TestCase):
    def test_openai_key_glued_to_word_char_is_redacted(self):
        text = "A" + FAKE_OPENAI
        self.assertNotIn(FAKE_OPENAI, redact.redact_secrets(text))

    def test_url_encoded_password_assignment_is_redacted(self):
        text = "password%20%3D%20%22FAKE_TEST_PW_abc123%22"
        self.assertNotIn(FAKE_PW, redact.redact_secrets(text))

    def test_null_byte_inside_openai_key_is_redacted(self):
        text = "sk-proj-FAKE_TEST\x00KEY_abcd1234efgh5678"
        out = redact.redact_secrets(text)
        self.assertNotIn("FAKE_TEST", out)
        self.assertNotIn("abcd1234efgh5678", out)

    def test_zero_width_space_inside_openai_key_is_redacted(self):
        text = "sk-\u200bproj-FAKE_TEST_KEY_abcd1234efgh5678"
        self.assertNotIn("FAKE_TEST_KEY_abcd1234efgh5678", redact.redact_secrets(text))

    def test_literal_unicode_escape_openai_key_is_redacted(self):
        text = "\\u0073k-proj-FAKE_TEST_KEY_abcd1234efgh5678"
        self.assertNotIn(FAKE_OPENAI, redact.redact_secrets(text))
        self.assertNotIn("FAKE_TEST_KEY_abcd1234efgh5678", redact.redact_secrets(text))

    def test_base64_encoded_password_assignment_is_not_stored_recoverable(self):
        import base64
        blob = base64.b64encode(f'password = "{FAKE_PW}"'.encode()).decode()
        conn = db.connect(":memory:")
        db.ingest(conn, [{"type": "trace", "id": "b64", "input": blob, "started_at": 1}], POLICY)
        stored = conn.execute("SELECT input FROM traces WHERE id='b64'").fetchone()[0]
        decoded = base64.b64decode(stored.encode()).decode()
        self.assertNotIn(FAKE_PW, decoded)


class MalformedIngestTest(_ServerCase):
    def test_non_object_ingest_payload_returns_400(self):
        for raw in (b"null", b"[]", b'"hi"', b'{"records": null}', b'{"records": "abc"}', b'{"records": [1,2]}'):
            code, body = self.req("/api/ingest", raw)
            self.assertEqual(code, 400, raw)
            self.assertNotEqual(code, 500, raw)

    def test_deeply_nested_json_array_returns_400_not_500(self):
        raw = b'{"records":' + b"[" * 200 + b"]" * 200 + b"}"
        code, _ = self.req("/api/ingest", raw)
        self.assertEqual(code, 400)


class QueryParamAndTracebackTest(_ServerCase):
    def test_invalid_days_returns_400_without_traceback(self):
        code, body = self.req("/?days=abc")
        self.assertEqual(code, 400)
        self.assertNotIn(b"Traceback", body)
        self.assertNotIn(b"ValueError", body)

    def test_invalid_offset_returns_400_without_traceback(self):
        code, body = self.req("/traces?offset=abc")
        self.assertEqual(code, 400)
        self.assertNotIn(b"Traceback", body)


class AttrsCrashTest(_ServerCase):
    def test_invalid_span_attrs_do_not_crash_trace_page(self):
        conn = db.connect(self.tmp)
        db.ingest(
            conn,
            [
                {"type": "trace", "id": "at", "input": "x", "started_at": 1, "ended_at": 2},
                {
                    "type": "span",
                    "id": "ats",
                    "trace_id": "at",
                    "kind": "tool",
                    "name": "bash",
                    "attrs": "NOT JSON",
                    "input": "{}",
                    "output": "y",
                    "started_at": 1,
                    "ended_at": 2,
                    "seq": 1,
                },
            ],
            POLICY,
        )
        conn.close()
        code, body = self.req("/trace/at")
        self.assertEqual(code, 200)
        self.assertNotIn(b"Traceback", body)


class ContentLengthHangTest(_ServerCase):
    def test_content_length_minus_one_does_not_hang(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=2)
        s.sendall(b"POST /api/ingest HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: -1\r\n\r\n{}")
        s.settimeout(1.5)
        try:
            data = s.recv(300)
        except socket.timeout:
            self.fail("server hung on Content-Length: -1")
        finally:
            s.close()
        self.assertTrue(data.startswith(b"HTTP/1.0 400") or data.startswith(b"HTTP/1.1 400"))


class OutOfOrderIngestTest(unittest.TestCase):
    def test_late_open_record_does_not_revert_closed_status(self):
        conn = db.connect(":memory:")
        db.ingest(conn, [{"type": "trace", "id": "oo", "ended_at": 9, "status": "ok", "output": "done"}], POLICY)
        db.ingest(conn, [{"type": "trace", "id": "oo", "input": "prompt", "started_at": 1, "status": "running"}], POLICY)
        row = conn.execute("SELECT status, input, output FROM traces WHERE id='oo'").fetchone()
        self.assertEqual(row["status"], "ok")
        self.assertEqual(row["input"], "prompt")
        self.assertEqual(row["output"], "done")


class OverflowInputTest(_ServerCase):
    def test_huge_started_at_returns_400_not_500(self):
        code, _ = self.req("/api/ingest", {"records": [{"type": "trace", "id": "ov", "started_at": 10**20}]})
        self.assertEqual(code, 400)

    def test_huge_days_query_returns_400_not_500(self):
        code, body = self.req("/?days=999999999999999999999")
        self.assertEqual(code, 400)
        self.assertNotIn(b"Traceback", body)


class CliRobustnessTest(unittest.TestCase):
    def _cli(self, args, env=None):
        import subprocess
        import sys
        e = os.environ.copy()
        if env:
            e.update(env)
        return subprocess.run(
            [sys.executable, "-m", "tracelite", *args],
            cwd=str(Path(__file__).resolve().parents[1]),
            env=e,
            capture_output=True,
            text=True,
        )

    def test_show_missing_trace_exits_cleanly_without_traceback(self):
        db_path = str(Path(tempfile.mkdtemp()) / "missing.db")
        r = self._cli(["show", "does-not-exist"], env={"TRACELITE_DB": db_path})
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("KeyError", r.stderr)

    def test_export_otlp_header_without_equals_exits_cleanly(self):
        db_path = str(Path(tempfile.mkdtemp()) / "hdr.db")
        out = str(Path(tempfile.mkdtemp()) / "o.json")
        r = self._cli(["export-otlp", "--out", out, "--header", "NOEQUALS"], env={"TRACELITE_DB": db_path})
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("ValueError", r.stderr)

    def test_corrupt_database_exits_cleanly_without_traceback(self):
        cdb = Path(tempfile.mkdtemp()) / "corrupt.db"
        cdb.write_bytes(b"this is not a sqlite database" + b"\x00" * 100)
        r = self._cli(["insights"], env={"TRACELITE_DB": str(cdb)})
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("DatabaseError", r.stderr)


if __name__ == "__main__":
    unittest.main()
