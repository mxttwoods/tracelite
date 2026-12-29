import json
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from tracelite import db, insights, otlp, pi_import, redact, review, server

FIXTURE = Path(__file__).parent / "fixtures" / "session.jsonl"
POLICY = redact.Policy("redacted", 8000)


def fixture_dir():
    root = Path(tempfile.mkdtemp())
    (root / "--work-app--").mkdir()
    shutil.copy(FIXTURE, root / "--work-app--" / "2026-12-01T10-00-00-000Z_sess-1.jsonl")
    return root


class ImportTest(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(":memory:")
        self.root = fixture_dir()

    def test_one_trace_per_prompt_with_linked_spans(self):
        pi_import.import_dir(self.conn, self.root)
        traces = self.conn.execute("SELECT * FROM trace_stats ORDER BY started_at").fetchall()
        self.assertEqual([t["input"] for t in traces], ["run the tests", "no, use pnpm vitest", "now refactor the parser"])
        self.assertEqual([t["status"] for t in traces], ["ok", "ok", "aborted"])
        self.assertEqual((traces[0]["llm_calls"], traces[0]["tool_calls"], traces[0]["tool_errors"]), (2, 1, 1))
        tool = self.conn.execute("SELECT * FROM spans WHERE kind='tool' ORDER BY seq LIMIT 1").fetchone()
        self.assertEqual(tool["parent_id"], "pi:sess-1:a1")
        self.assertEqual(json.loads(tool["input"]), {"command": "npm test"})
        self.assertEqual(traces[0]["output"], "There is no test script in package.json.")
        self.assertAlmostEqual(traces[0]["cost"], 0.00645 + 0.0039)

    def test_reimport_is_a_noop_and_force_does_not_duplicate(self):
        pi_import.import_dir(self.conn, self.root)
        again = pi_import.import_dir(self.conn, self.root)
        self.assertEqual(again["unchanged"], 1)
        pi_import.import_dir(self.conn, self.root, force=True)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM spans").fetchone()[0], 7)

    def test_secrets_in_tool_output_are_redacted(self):
        pi_import.import_dir(self.conn, self.root)
        out = self.conn.execute("SELECT output FROM spans WHERE kind='tool' AND status='error'").fetchone()[0]
        self.assertNotIn("fake_secret_value_abcd1234", out)
        self.assertIn("[REDACTED", out)

    def test_plugin_takeover_skips_session_and_drops_overlapping_imports(self):
        pi_import.import_dir(self.conn, self.root)
        started = self.conn.execute("SELECT started_at FROM traces WHERE input='now refactor the parser'").fetchone()[0]
        db.ingest(self.conn, [{"type": "session", "id": "sess-1", "source": "pi-plugin", "started_at": started}], POLICY)
        inputs = [r[0] for r in self.conn.execute("SELECT input FROM traces ORDER BY started_at")]
        self.assertEqual(inputs, ["run the tests", "no, use pnpm vitest"])
        self.assertEqual(pi_import.import_dir(self.conn, self.root, force=True)["live"], 1)


class IngestTest(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(":memory:")

    def test_later_records_fill_in_fields_without_erasing(self):
        db.ingest(self.conn, [{"type": "trace", "id": "t", "input": "hi", "status": "running", "started_at": 1}], POLICY)
        db.ingest(self.conn, [{"type": "trace", "id": "t", "status": "ok", "ended_at": 5}], POLICY)
        t = self.conn.execute("SELECT * FROM traces").fetchone()
        self.assertEqual((t["input"], t["status"], t["ended_at"]), ("hi", "ok", 5))

    def test_metadata_policy_keeps_numbers_and_drops_content(self):
        policy = redact.Policy("metadata", 8000)
        db.ingest(self.conn, [
            {"type": "trace", "id": "t", "input": "secret plan"},
            {"type": "span", "id": "s", "trace_id": "t", "kind": "tool", "name": "bash", "input": "{\"command\":\"cat .env\"}",
             "output": "A=1", "error": "boom token=abc123def456ghi", "status": "error", "output_tokens": 7},
        ], policy)
        t = self.conn.execute("SELECT input FROM traces").fetchone()
        s = self.conn.execute("SELECT * FROM spans").fetchone()
        self.assertIsNone(t["input"])
        self.assertEqual((s["input"], s["output"], s["output_tokens"]), (None, None, 7))
        self.assertIn("[REDACTED]", s["error"])

    def test_redaction_patterns(self):
        cases = {
            "Authorization: Bearer abcdef1234567890abcdef": "abcdef1234567890",
            "postgres://user:FAKE_TEST_VALUE_xyz99@db/x": "FAKE_TEST_VALUE_xyz99",
            "AKIAABCDEFGHIJKLMNOP": "AKIAABCDEFGHIJKLMNOP",
            "password = \"FAKE_TEST_PW_abc123\"": "FAKE_TEST_PW_abc123",
        }
        for text, secret in cases.items():
            self.assertNotIn(secret, redact.redact_secrets(text), text)
        self.assertEqual(redact.redact_secrets("max_tokens=100000000"), "max_tokens=100000000")

    def test_invalid_verdict_is_rejected(self):
        with self.assertRaises(ValueError):
            db.add_annotation(self.conn, "t", "maybe")


class OtlpTest(unittest.TestCase):
    def test_round_trip_keeps_structure_and_usage(self):
        src = db.connect(":memory:")
        pi_import.import_dir(src, fixture_dir())
        ids = [r[0] for r in src.execute("SELECT id FROM traces")]
        payload = json.loads(json.dumps(otlp.to_otlp(src, ids)))
        spans = payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
        names = {s["name"].split(" ")[0] for s in spans}
        self.assertEqual(names, {"invoke_agent", "chat", "execute_tool"})
        chat = next(s for s in spans if s["name"].startswith("chat"))
        keys = {a["key"] for a in chat["attributes"]}
        self.assertTrue({"gen_ai.usage.input_tokens", "gen_ai.provider.name", "langfuse.observation.type"} <= keys)

        dst = db.connect(":memory:")
        db.ingest(dst, otlp.from_otlp(payload), POLICY)
        self.assertEqual(dst.execute("SELECT COUNT(*) FROM traces").fetchone()[0], 3)
        self.assertEqual(dst.execute("SELECT COUNT(*) FROM spans WHERE kind='tool'").fetchone()[0], 2)
        a = src.execute("SELECT SUM(input_tokens), SUM(cache_read), SUM(output_tokens) FROM spans").fetchone()
        b = dst.execute("SELECT SUM(input_tokens), SUM(cache_read), SUM(output_tokens) FROM spans").fetchone()
        self.assertEqual(tuple(a), tuple(b))
        tool = dst.execute("SELECT parent_id FROM spans WHERE kind='tool' LIMIT 1").fetchone()[0]
        self.assertTrue(dst.execute("SELECT 1 FROM spans WHERE id = ? AND kind='llm'", (tool,)).fetchone())

    def test_no_content_export_has_no_prompts(self):
        src = db.connect(":memory:")
        pi_import.import_dir(src, fixture_dir())
        ids = [r[0] for r in src.execute("SELECT id FROM traces")]
        text = json.dumps(otlp.to_otlp(src, ids, content=False))
        self.assertNotIn("run the tests", text)
        self.assertNotIn("npm test", text)


def synthetic(conn, n_runs=12):
    """Runs where `deploy` always fails and every third run gets a correction."""
    recs = [{"type": "session", "id": "S", "source": "pi-plugin"}]
    for i in range(n_runs):
        tid = f"T{i:02d}"
        prompt = "no, that's wrong" if i % 3 == 2 else f"task {i}"
        recs.append({"type": "trace", "id": tid, "session_id": "S", "started_at": 1_000_000 + i * 1000,
                     "ended_at": 1_000_500 + i * 1000, "input": prompt, "status": "ok"})
        recs.append({"type": "span", "id": f"{tid}-l", "trace_id": tid, "kind": "llm", "seq": 1, "model": "m",
                     "provider": "p", "input_tokens": 100000, "cache_read": 0, "output_tokens": 10, "cost": 0.5})
        for j in range(3):
            recs.append({"type": "span", "id": f"{tid}-t{j}", "trace_id": tid, "parent_id": f"{tid}-l", "kind": "tool",
                         "name": "bash", "seq": 2 + j, "status": "error", "input": json.dumps({"command": "make deploy"}),
                         "error": "make: *** No rule to make target 'deploy'"})
    db.ingest(conn, recs, POLICY)


class InsightsTest(unittest.TestCase):
    def test_rules_fire_on_their_patterns(self):
        conn = db.connect(":memory:")
        synthetic(conn, n_runs=21)
        by_rule = {i.rule: i for i in insights.run(conn)}
        self.assertIn("tool_failures", by_rule)
        self.assertIn("failing_commands", by_rule)
        self.assertIn("make deploy", by_rule["failing_commands"].title)
        self.assertIn("repeated_calls", by_rule)
        self.assertIn("corrections", by_rule)
        corrected = [tid for _, tid in by_rule["corrections"].evidence]
        self.assertEqual(corrected, ["T01", "T04", "T07", "T10", "T13", "T16", "T19"])
        self.assertIn("cache_efficiency", by_rule)

    def test_clean_data_raises_nothing_but_review_progress(self):
        conn = db.connect(":memory:")
        db.ingest(conn, [{"type": "trace", "id": "t", "input": "hi", "status": "ok", "started_at": 1}], POLICY)
        self.assertEqual([i.rule for i in insights.run(conn)], ["review_progress"])


class ReviewTest(unittest.TestCase):
    def test_queue_puts_suspicious_first_and_mixes_in_random_runs(self):
        conn = db.connect(":memory:")
        recs = []
        for i in range(20):
            tid = f"T{i:02d}"
            recs.append({"type": "trace", "id": tid, "session_id": "S", "started_at": i, "input": f"x{i}",
                         "status": "aborted" if i < 5 else "ok"})
            recs.append({"type": "span", "id": f"{tid}-l", "trace_id": tid, "kind": "llm", "seq": 1})
        db.ingest(conn, recs, POLICY)
        q = review.queue(conn, limit=8, seed=1)
        self.assertEqual([i["reasons"] == ["random sample"] for i in q],
                         [False, False, False, True, False, False, True, True])
        db.add_annotation(conn, q[0]["trace"]["id"], "fail", "broke", ["wrong-tool"])
        self.assertNotIn(q[0]["trace"]["id"], [i["trace"]["id"] for i in review.queue(conn, limit=50)])
        tx = review.taxonomy(conn)
        self.assertEqual(tx["labels"][0][0], "wrong-tool")
        self.assertIn("broke", review.clustering_prompt(conn))


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp()) / "t.db"
        db.connect(cls.tmp).close()
        server.Handler.db_path = cls.tmp
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.httpd.verbose = False
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def req(self, path, body=None, ctype="application/json", headers=None):
        data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        hdrs = {"Content-Type": ctype}
        if body is not None:
            hdrs["Origin"] = self.base
        if headers:
            hdrs.update(headers)
        r = urllib.request.Request(self.base + path, data=data, headers=hdrs)
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def test_ingest_then_every_page_renders(self):
        conn = db.connect(":memory:")
        synthetic(conn)
        rows = [dict(r) for r in conn.execute("SELECT * FROM spans")]
        traces = [dict(r) for r in conn.execute("SELECT * FROM traces")]
        records = [{"type": "session", "id": "S", "source": "pi-plugin"}] + \
            [{"type": "trace", **t} for t in traces] + [{"type": "span", **s} for s in rows]
        code, body = self.req("/api/ingest", {"records": records})
        self.assertEqual((code, json.loads(body)["written"]), (200, len(records)))
        for path in ["/", "/?days=0", "/traces", "/traces?q=deploy&status=ok", "/review", "/insights?days=0",
                     "/taxonomy", "/trace/T00", "/trace/T00.md"]:
            code, body = self.req(path)
            self.assertEqual(code, 200, path)
        self.assertIn("make deploy", self.req("/trace/T00")[1])
        self.assertEqual(self.req("/trace/nope")[0], 404)

    def test_annotation_form_and_api(self):
        db.ingest(db.connect(self.tmp), [{"type": "trace", "id": "A1", "input": "x", "started_at": 1}], POLICY)
        code, _ = self.req("/annotate/A1", b"verdict=fail&note=wrong+file&labels=wrong-file%2C+scope", "application/x-www-form-urlencoded")
        self.assertEqual(code, 200)  # urllib follows the redirect to the trace page
        code, _ = self.req("/api/annotations", {"trace_id": "A1", "verdict": "pass", "labels": ["ok"]})
        self.assertEqual(code, 200)
        code, _ = self.req("/api/annotations", {"trace_id": "A1", "verdict": "meh"})
        self.assertEqual(code, 400)
        a = db.latest_annotation(db.connect(self.tmp), "A1")
        self.assertEqual((a["verdict"], json.loads(a["labels"])), ("pass", ["ok"]))

    def test_otlp_endpoint_rejects_protobuf(self):
        self.assertEqual(self.req("/v1/traces", b"\x0a\x00", "application/x-protobuf")[0], 415)


class StartupTest(unittest.TestCase):
    """Tests for database initialization and startup scenarios."""

    def test_database_creates_schema_on_connect(self):
        conn = db.connect(":memory:")
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        self.assertTrue({"sessions", "traces", "spans", "annotations"} <= tables)
        conn.close()

    def test_database_persists_to_file(self):
        tmp = Path(tempfile.mkdtemp()) / "test.db"
        conn = db.connect(tmp)
        db.ingest(conn, [{"type": "trace", "id": "persisted", "input": "test", "started_at": 1}], POLICY)
        conn.close()
        self.assertTrue(tmp.exists())
        conn2 = db.connect(tmp, init=False)
        t = conn2.execute("SELECT * FROM traces WHERE id='persisted'").fetchone()
        self.assertIsNotNone(t)
        self.assertEqual(t["input"], "test")
        conn2.close()
        tmp.unlink()

    def test_restart_with_existing_database_preserves_data(self):
        tmp = Path(tempfile.mkdtemp()) / "restart.db"
        conn1 = db.connect(tmp)
        db.ingest(conn1, [
            {"type": "session", "id": "s1", "source": "test"},
            {"type": "trace", "id": "t1", "session_id": "s1", "input": "original", "started_at": 1},
            {"type": "span", "id": "sp1", "trace_id": "t1", "kind": "llm", "seq": 1}
        ], POLICY)
        conn1.close()
        conn2 = db.connect(tmp, init=False)
        db.ingest(conn2, [{"type": "trace", "id": "t2", "input": "new trace", "started_at": 2}], POLICY)
        traces = conn2.execute("SELECT id, input FROM traces ORDER BY started_at").fetchall()
        self.assertEqual(len(traces), 2)
        self.assertEqual(traces[0]["input"], "original")
        self.assertEqual(traces[1]["input"], "new trace")
        conn2.close()
        tmp.unlink()


class MalformedInputTest(unittest.TestCase):
    """Tests for handling malformed or invalid input."""

    def setUp(self):
        self.conn = db.connect(":memory:")

    def test_record_without_id_is_rejected(self):
        with self.assertRaises(ValueError):
            db.ingest(self.conn, [{"type": "trace", "input": "no id"}], POLICY)

    def test_unknown_record_type_is_skipped(self):
        n = db.ingest(self.conn, [{"type": "unknown", "id": "x", "data": "ignored"}], POLICY)
        self.assertEqual(n, 0)

    def test_empty_records_list_works(self):
        n = db.ingest(self.conn, [], POLICY)
        self.assertEqual(n, 0)

    def test_very_long_content_is_truncated(self):
        policy = redact.Policy("redacted", 100)
        long_text = "x" * 500
        db.ingest(self.conn, [{"type": "trace", "id": "long", "input": long_text, "started_at": 1}], policy)
        t = self.conn.execute("SELECT input FROM traces WHERE id='long'").fetchone()
        self.assertLess(len(t["input"]), 200)
        self.assertIn("chars cut", t["input"])


class ServerBadInputTest(unittest.TestCase):
    """Tests for server handling of malformed requests."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp()) / "bad.db"
        db.connect(cls.tmp).close()
        server.Handler.db_path = cls.tmp
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.httpd.verbose = False
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def req(self, path, body=None, ctype="application/json", headers=None):
        data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        hdrs = {"Content-Type": ctype}
        if body is not None:
            hdrs["Origin"] = self.base
        if headers:
            hdrs.update(headers)
        r = urllib.request.Request(self.base + path, data=data, headers=hdrs)
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def test_invalid_json_returns_400(self):
        code, body = self.req("/api/ingest", b"not json")
        self.assertEqual(code, 400)

    def test_missing_trace_id_in_annotation_returns_400(self):
        code, body = self.req("/api/annotations", {"verdict": "pass"})
        self.assertEqual(code, 400)

    def test_health_endpoint_works(self):
        code, body = self.req("/api/health")
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(body)["ok"])


class LocalhostBindingTest(unittest.TestCase):
    """Verify the server binds only to localhost by default."""

    def test_default_bind_is_localhost(self):
        import inspect
        sig = inspect.signature(server.serve)
        host_default = sig.parameters["host"].default
        self.assertEqual(host_default, "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
