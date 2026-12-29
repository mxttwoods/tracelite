"""Red-team tests for tracelite v0.1.0.

Each test asserts the safe/correct behavior. On this release they fail, which
is the point: a failure is a confirmed bug. Do not skip these tests.
"""
from __future__ import annotations

import http.client
import json
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from tracelite import db, redact, server

POLICY = redact.Policy("redacted", 8000)


def _start_server():
    tmp = Path(tempfile.mkdtemp()) / "redteam.db"
    db.connect(tmp).close()
    server.Handler.db_path = tmp
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    httpd.verbose = False
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return tmp, httpd


def _req(base, path, body=None, ctype="application/json", headers=None, method=None):
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
    hdrs = {}
    if data is not None:
        hdrs["Content-Type"] = ctype
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(base + path, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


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

    def test_rt15_stripe_and_npm_tokens_are_redacted(self):
        stripe = "sk_" + "live_" + ("ab" * 13)
        npm = "npm_" + ("ab" * 16)
        self.assertNotIn(stripe, redact.redact_secrets("key " + stripe))
        self.assertNotIn(npm, redact.redact_secrets("token " + npm))


class HttpRedteamTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp, cls.httpd = _start_server()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"

    def setUp(self):
        # Other tests start their own servers and overwrite the class-level db_path.
        server.Handler.db_path = self.tmp

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def test_rt03_cross_origin_text_plain_ingest_is_rejected(self):
        payload = json.dumps({
            "records": [{"type": "trace", "id": "csrf-ingest", "started_at": 1,
                         "input": "from-evil", "status": "ok"}]
        }).encode()
        code, _ = _req(self.base, "/api/ingest", payload, ctype="text/plain",
                       headers={"Origin": "http://evil.example"})
        row = db.connect(self.tmp, init=False).execute(
            "SELECT input FROM traces WHERE id='csrf-ingest'").fetchone()
        self.assertIsNone(row, "cross-origin text/plain POST wrote a trace")
        self.assertIn(code, (400, 403, 415))

    def test_rt04_cross_origin_annotate_form_is_rejected(self):
        db.ingest(db.connect(self.tmp), [
            {"type": "trace", "id": "csrf-ann", "started_at": 1, "input": "x", "status": "ok"}
        ], POLICY)
        code, _ = _req(self.base, "/annotate/csrf-ann", b"verdict=fail&note=csrf-note",
                       ctype="application/x-www-form-urlencoded",
                       headers={"Origin": "http://evil.example"})
        ann = db.latest_annotation(db.connect(self.tmp, init=False), "csrf-ann")
        self.assertIsNone(ann, "cross-origin form POST saved a review")
        self.assertIn(code, (400, 403, 415))

    def test_rt05_non_local_host_header_is_rejected(self):
        port = self.httpd.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/health", headers={"Host": "evil.example"})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        self.assertNotEqual(resp.status, 200, body)
        self.assertNotIn(b'"ok": true', body)

    def test_rt06_string_started_at_must_not_crash_overview(self):
        tmp, httpd = _start_server()
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        try:
            code, body = _req(base, "/api/ingest", {"records": [
                {"type": "trace", "id": "bad-ts", "started_at": "not-a-number",
                 "input": "x", "status": "ok"}
            ]})
            page_code, page = _req(base, "/")
            self.assertNotEqual(page_code, 500, page[:300])
            self.assertIn(code, (200, 400))
        finally:
            httpd.shutdown()

    def test_rt07_out_of_range_timestamp_must_not_crash_pages(self):
        tmp, httpd = _start_server()
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        try:
            huge = 254402300800000  # year 10031 in ms; SQLite INTEGER accepts it
            code, body = _req(base, "/api/ingest", {"records": [
                {"type": "trace", "id": "huge-ts", "started_at": huge, "ended_at": huge,
                 "input": "x", "status": "ok"}
            ]})
            self.assertEqual(code, 200, body)
            for path in ("/", "/trace/huge-ts", "/trace/huge-ts.md"):
                page_code, page = _req(base, path)
                self.assertEqual(page_code, 200, f"{path} -> {page_code} {page[:200]}")
        finally:
            httpd.shutdown()

    def test_rt08_invalid_span_attrs_must_not_crash_trace_page(self):
        tmp, httpd = _start_server()
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        try:
            code, body = _req(base, "/api/ingest", {"records": [
                {"type": "trace", "id": "bad-attrs", "started_at": 1, "input": "x", "status": "ok"},
                {"type": "span", "id": "bad-attrs-l", "trace_id": "bad-attrs", "kind": "llm",
                 "seq": 1, "attrs": "NOT JSON", "started_at": 1, "ended_at": 2},
            ]})
            page_code, page = _req(base, "/trace/bad-attrs")
            self.assertNotEqual(page_code, 500, page[:300])
            self.assertIn(code, (200, 400))
        finally:
            httpd.shutdown()

    def test_rt09_wrong_typed_ingest_payloads_return_400(self):
        cases = [
            b"[1,2,3]",
            json.dumps({"records": "nope"}).encode(),
            json.dumps({"records": {"type": "trace", "id": "x"}}).encode(),
            json.dumps({"records": ["trace"]}).encode(),
            json.dumps({"records": None}).encode(),
            json.dumps({"records": [None]}).encode(),
        ]
        for raw in cases:
            code, body = _req(self.base, "/api/ingest", raw)
            self.assertEqual(code, 400, f"{raw!r} -> {code} {body[:120]}")

    def test_rt10_negative_content_length_does_not_hang(self):
        port = self.httpd.server_address[1]
        sock = socket.create_connection(("127.0.0.1", port), timeout=2)
        sock.sendall(
            b"POST /api/ingest HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\nContent-Length: -1\r\n\r\n"
        )
        sock.settimeout(1.5)
        t0 = time.time()
        try:
            data = sock.recv(300)
        except socket.timeout:
            sock.close()
            self.fail("Content-Length: -1 hung the handler (rfile.read(-1) waits for EOF)")
        sock.close()
        self.assertLess(time.time() - t0, 1.5)
        self.assertTrue(data.startswith(b"HTTP/"), data)
        self.assertIn(b"400", data.split(b"\r\n", 1)[0])

    def test_rt11_annotation_labels_string_is_not_split_into_characters(self):
        db.ingest(db.connect(self.tmp), [
            {"type": "trace", "id": "lab-str", "started_at": 1, "input": "x", "status": "ok"}
        ], POLICY)
        code, body = _req(self.base, "/api/annotations",
                          {"trace_id": "lab-str", "verdict": "fail", "labels": "wrong-file"})
        self.assertEqual(code, 200, body)
        ann = db.latest_annotation(db.connect(self.tmp, init=False), "lab-str")
        self.assertEqual(json.loads(ann["labels"]), ["wrong-file"])

    def test_rt12_non_integer_query_params_do_not_500_or_leak_traceback(self):
        for path in ("/?days=abc", "/traces?offset=abc", "/insights?days=abc"):
            code, body = _req(self.base, path)
            self.assertNotEqual(code, 500, f"{path} -> {code}")
            self.assertNotIn(b"Traceback", body)
            self.assertNotIn(b"File \"", body)

    def test_rt18_otlp_non_object_body_returns_400(self):
        code, body = _req(self.base, "/v1/traces", b"[1,2,3]")
        self.assertEqual(code, 400, body)

    def test_rt14_chunked_ingest_is_accepted_or_rejected_cleanly(self):
        port = self.httpd.server_address[1]
        payload = json.dumps({
            "records": [{"type": "trace", "id": "chunked-1", "started_at": 1,
                         "input": "chunked", "status": "ok"}]
        }).encode()
        chunk = f"{len(payload):x}\r\n".encode() + payload + b"\r\n0\r\n\r\n"
        sock = socket.create_connection(("127.0.0.1", port), timeout=3)
        sock.sendall(
            b"POST /api/ingest HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk
        )
        sock.settimeout(2)
        data = sock.recv(500)
        sock.close()
        row = db.connect(self.tmp, init=False).execute(
            "SELECT input FROM traces WHERE id='chunked-1'").fetchone()
        stored = row["input"] if row else None
        # Either decode the chunked body and store the trace, or reject with 4xx.
        # Current behavior: HTTP 200 written 0, nothing stored.
        self.assertTrue(
            stored == "chunked" or data.startswith(b"HTTP/1.0 4") or data.startswith(b"HTTP/1.1 4"),
            f"chunked ingest neither stored nor rejected: resp={data!r} stored={stored!r}",
        )


class DbCliRedteamTest(unittest.TestCase):
    def test_rt13_connect_opens_older_partial_schema(self):
        path = Path(tempfile.mkdtemp()) / "old.db"
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE traces (id TEXT PRIMARY KEY, input TEXT)")
        conn.execute("INSERT INTO traces VALUES ('old', 'legacy')")
        conn.commit()
        conn.close()
        opened = db.connect(path)
        row = opened.execute("SELECT input FROM traces WHERE id='old'").fetchone()
        opened.close()
        self.assertEqual(row[0], "legacy")

    def test_rt16_show_unknown_id_exits_cleanly(self):
        from tracelite.cli import main as cli_main
        path = Path(tempfile.mkdtemp()) / "cli.db"
        db.connect(path).close()
        try:
            rc = cli_main(["--db", str(path), "show", "does-not-exist"])
        except KeyError as exc:
            self.fail(f"show unknown id raised KeyError({exc!r}) instead of a clean error")
        self.assertNotEqual(rc, 0)

    def test_rt17_export_header_without_equals_exits_cleanly(self):
        from tracelite.cli import main as cli_main
        path = Path(tempfile.mkdtemp()) / "cli.db"
        db.connect(path).close()
        out = Path(tempfile.mkdtemp()) / "out.json"
        try:
            rc = cli_main(["--db", str(path), "export-otlp", "--out", str(out), "--header", "nocolon"])
        except ValueError as exc:
            self.fail(f"export-otlp --header without '=' raised {exc!r}")
        self.assertNotEqual(rc, 0)
