# Red-team findings: tracelite v0.1.0

Branch: `release/v0.1.0-redteam`  
Base: `release/v0.1.0`  
These tests assert expected behavior and currently fail. Bugs are not fixed on this branch.

## Findings

### RT-01 — JSON-quoted passwords and API keys skip redaction
- **Severity:** high
- **Repro:**
  ```sh
  python3 -c 'from tracelite.redact import redact_secrets; print(redact_secrets("{\"password\":\"FAKE_TEST_PW_abc123\"}")); print(redact_secrets("{\"api_key\": \"abcd1234efgh5678\"}"))'
  ```
- **Actual:** both strings are returned unchanged. The assignment regex requires `key[:=]value` and does not allow a closing quote on the key, so `"password":"..."` and `"api_key": "..."` never match. Ingest stores the secret; `/trace/<id>.md` returns it.
- **Expected:** quoted JSON keys named password / api_key / token / secret are redacted the same way as `password=...`.
- **Test:** `tests.test_redteam.RedactionRedteamTest.test_rt01_json_quoted_password_and_api_key_are_redacted`

### RT-02 — Truncate-before-redact leaves partial API keys
- **Severity:** high
- **Repro:**
  ```sh
  python3 - <<'PY'
  from tracelite.redact import Policy
  secret = "sk-" + "B"*30
  text = "x"*54 + " " + secret + " " + "y"*90
  print(Policy("redacted", 100).apply(text, "input"))
  PY
  ```
- **Actual:** stored value contains `sk-BBBBBBBBBBBB` (the head slice of the key). Full-string redaction would have replaced the whole key; truncation splits it so the remaining prefix no longer matches `\bsk-...{20,}`. A key sitting at the end of a long field can also leave only the trailing body of the key in the kept tail.
- **Expected:** redact first, then truncate; or redact across the kept head and tail so no `sk-` / key fragment is stored.
- **Test:** `tests.test_redteam.RedactionRedteamTest.test_rt02_truncation_must_not_leave_partial_api_keys`

### RT-03 — Cross-origin `text/plain` POST writes traces (CSRF)
- **Severity:** high
- **Repro:** start `tracelite serve`, then
  ```sh
  curl -s -D- -X POST http://127.0.0.1:7411/api/ingest \
    -H 'Origin: http://evil.example' -H 'Content-Type: text/plain' \
    --data '{"records":[{"type":"trace","id":"csrf-ingest","started_at":1,"input":"from-evil","status":"ok"}]}'
  ```
- **Actual:** HTTP 200 `{"ok": true, "written": 1}` and the trace is stored. `/api/ingest` never checks Content-Type, Origin, or Host. A browser treats `Content-Type: text/plain` as a simple request, so a page on another origin can POST JSON to localhost without a CORS preflight.
- **Expected:** reject non-JSON content types and/or cross-origin POSTs (403/415); do not write the record.
- **Test:** `tests.test_redteam.HttpRedteamTest.test_rt03_cross_origin_text_plain_ingest_is_rejected`

### RT-04 — Cross-origin review form POST is accepted (CSRF)
- **Severity:** high
- **Repro:** ingest a trace `csrf-ann`, then
  ```sh
  curl -s -D- -X POST http://127.0.0.1:7411/annotate/csrf-ann \
    -H 'Origin: http://evil.example' \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    --data 'verdict=fail&note=csrf-note'
  ```
- **Actual:** HTTP 303 to `/trace/csrf-ann?saved=1` and the annotation is stored. The UI form has no CSRF token and the handler ignores Origin.
- **Expected:** reject cross-origin form POSTs; do not write the annotation.
- **Test:** `tests.test_redteam.HttpRedteamTest.test_rt04_cross_origin_annotate_form_is_rejected`

### RT-05 — No Host header check (DNS rebinding)
- **Severity:** high
- **Repro:**
  ```sh
  curl -s -D- http://127.0.0.1:7411/api/health -H 'Host: evil.example'
  ```
- **Actual:** HTTP 200 `{"ok": true, "db": "<path>"}`. Any Host is accepted, so a DNS-rebinding page can become same-origin with the localhost server and read traces. `/api/health` also returns the database path.
- **Expected:** reject Host values other than localhost / 127.0.0.1 / [::1] (with the bound port).
- **Test:** `tests.test_redteam.HttpRedteamTest.test_rt05_non_local_host_header_is_rejected`

### RT-06 — String `started_at` is stored and bricks the Overview
- **Severity:** high
- **Repro:**
  ```sh
  curl -s -X POST http://127.0.0.1:7411/api/ingest -H 'Content-Type: application/json' \
    --data '{"records":[{"type":"trace","id":"bad-ts","started_at":"not-a-number","input":"x","status":"ok"}]}'
  curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:7411/
  ```
- **Actual:** ingest returns 200. `GET /` and `GET /traces` return 500 (`TypeError: unsupported operand type(s) for /: 'str' and 'int'` in `fmt_ts`). One bad record takes down the UI until the row is removed.
- **Expected:** reject non-integer timestamps with 400, or render the page without crashing.
- **Test:** `tests.test_redteam.HttpRedteamTest.test_rt06_string_started_at_must_not_crash_overview`

### RT-07 — Out-of-range timestamps brick Overview, trace page, and Markdown
- **Severity:** high
- **Repro:**
  ```sh
  curl -s -X POST http://127.0.0.1:7411/api/ingest -H 'Content-Type: application/json' \
    --data '{"records":[{"type":"trace","id":"huge-ts","started_at":254402300800000,"ended_at":254402300800000,"input":"x","status":"ok"}]}'
  curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:7411/
  ```
- **Actual:** ingest 200. `GET /`, `GET /trace/huge-ts`, and `GET /trace/huge-ts.md` return 500 (`ValueError: year 10031 is out of range`). `started_at=2**63-1` does the same.
- **Expected:** reject timestamps outside datetime range, or format them without crashing.
- **Test:** `tests.test_redteam.HttpRedteamTest.test_rt07_out_of_range_timestamp_must_not_crash_pages`

### RT-08 — Non-JSON span `attrs` crash the trace page
- **Severity:** high
- **Repro:**
  ```sh
  curl -s -X POST http://127.0.0.1:7411/api/ingest -H 'Content-Type: application/json' \
    --data '{"records":[{"type":"trace","id":"bad-attrs","started_at":1,"input":"x","status":"ok"},{"type":"span","id":"bad-attrs-l","trace_id":"bad-attrs","kind":"llm","seq":1,"attrs":"NOT JSON","started_at":1,"ended_at":2}]}'
  curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:7411/trace/bad-attrs
  ```
- **Actual:** ingest 200 because a string `attrs` is stored as-is. `GET /trace/bad-attrs` returns 500 (`json.decoder.JSONDecodeError` in `waterfall`).
- **Expected:** reject invalid attrs JSON, or skip unreadable attrs when rendering.
- **Test:** `tests.test_redteam.HttpRedteamTest.test_rt08_invalid_span_attrs_must_not_crash_trace_page`

### RT-09 — Wrong-typed ingest payloads return 500 instead of 400
- **Severity:** med
- **Repro:**
  ```sh
  curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:7411/api/ingest \
    -H 'Content-Type: application/json' --data '[1,2,3]'
  curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:7411/api/ingest \
    -H 'Content-Type: application/json' --data '{"records":"nope"}'
  ```
- **Actual:** HTTP 500 `{"error": "internal error"}` for a JSON list body, `records` as a string/object/null, a non-object record, or `[null]`. Malformed JSON correctly returns 400; type errors are uncaught (`AttributeError` / `TypeError`).
- **Expected:** 400 with an error message; server stays up.
- **Test:** `tests.test_redteam.HttpRedteamTest.test_rt09_wrong_typed_ingest_payloads_return_400`

### RT-10 — `Content-Length: -1` hangs the request handler
- **Severity:** med
- **Repro:** open a TCP connection to the server and send
  ```
  POST /api/ingest HTTP/1.1
  Host: 127.0.0.1
  Content-Type: application/json
  Content-Length: -1

  ```
  Leave the socket open.
- **Actual:** no response for at least 1.5s. `_body()` does `int("-1")` then `rfile.read(-1)`, which reads until EOF. A client that never closes the write side ties up a handler thread. Closing the write side makes the read finish and the ingest succeed.
- **Expected:** reject negative Content-Length with 400 immediately.
- **Test:** `tests.test_redteam.HttpRedteamTest.test_rt10_negative_content_length_does_not_hang`

### RT-11 — Annotation `labels` sent as a string are stored as characters
- **Severity:** med
- **Repro:**
  ```sh
  curl -s -X POST http://127.0.0.1:7411/api/annotations -H 'Content-Type: application/json' \
    --data '{"trace_id":"T1","verdict":"fail","labels":"wrong-file"}'
  ```
- **Actual:** HTTP 200. Stored labels are `["-", "e", "f", "g", "i", "l", "n", "o", "r", "w"]` because `add_annotation` iterates the string.
- **Expected:** accept a single string as one label, or reject non-list labels with 400.
- **Test:** `tests.test_redteam.HttpRedteamTest.test_rt11_annotation_labels_string_is_not_split_into_characters`

### RT-12 — Non-integer `days`/`offset` return 500 and leak a traceback
- **Severity:** med
- **Repro:**
  ```sh
  curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:7411/?days=abc'
  curl -s 'http://127.0.0.1:7411/traces?offset=abc' | head
  ```
- **Actual:** HTTP 500 HTML page whose body includes the full Python traceback (`ValueError: invalid literal for int()`), including filesystem paths.
- **Expected:** 400, or ignore the bad param and use the default; never render a traceback to the client.
- **Test:** `tests.test_redteam.HttpRedteamTest.test_rt12_non_integer_query_params_do_not_500_or_leak_traceback`

### RT-13 — Restart against an older/partial schema DB fails
- **Severity:** med
- **Repro:**
  ```sh
  python3 - <<'PY'
  import sqlite3, tempfile
  from pathlib import Path
  from tracelite import db
  p = Path(tempfile.mkdtemp()) / "old.db"
  c = sqlite3.connect(p)
  c.execute("CREATE TABLE traces (id TEXT PRIMARY KEY, input TEXT)")
  c.execute("INSERT INTO traces VALUES ('old','legacy')")
  c.commit(); c.close()
  db.connect(p)
  PY
  ```
- **Actual:** `sqlite3.OperationalError: no such column: session_id`. `CREATE TABLE IF NOT EXISTS` leaves the old `traces` table in place, then `CREATE VIEW trace_stats` references columns that do not exist. `tracelite serve` cannot start on that file.
- **Expected:** migrate missing columns, or refuse with a clear error that names the schema mismatch. Existing rows should remain readable after upgrade.
- **Test:** `tests.test_redteam.DbCliRedteamTest.test_rt13_connect_opens_older_partial_schema`

### RT-14 — Chunked POST /api/ingest returns 200 and writes nothing
- **Severity:** med
- **Repro:** send `POST /api/ingest` with `Transfer-Encoding: chunked` and a JSON body (no Content-Length).
- **Actual:** HTTP 200 `{"ok": true, "written": 0}`. The stdlib handler does not decode chunked bodies; `_body()` reads Content-Length 0 and `json.loads(b"{}")` succeeds on the empty read. The client thinks ingest worked.
- **Expected:** decode chunked bodies, or reject Transfer-Encoding: chunked with 411/400.
- **Test:** `tests.test_redteam.HttpRedteamTest.test_rt14_chunked_ingest_is_accepted_or_rejected_cleanly`

### RT-15 — Stripe `sk_live_` and npm tokens are not redacted
- **Severity:** med
- **Repro:**
  ```sh
  python3 -c 'from tracelite.redact import redact_secrets; s="sk_"+"live_"+"ab"*13; n="npm_"+"ab"*16; print(redact_secrets(s)); print(redact_secrets(n))'
  ```
- **Actual:** both values are returned unchanged. The OpenAI pattern requires `sk-` (hyphen), so `sk_live_` / `sk_test_` miss. There is no npm token pattern. README says redacted mode replaces "API keys, tokens".
- **Expected:** Stripe secret keys and npm tokens are replaced with a `[REDACTED:…]` marker.
- **Test:** `tests.test_redteam.RedactionRedteamTest.test_rt15_stripe_and_npm_tokens_are_redacted`

### RT-16 — `tracelite show` unknown id raises KeyError
- **Severity:** low
- **Repro:**
  ```sh
  python3 -m tracelite --db /tmp/empty.db show does-not-exist
  ```
- **Actual:** uncaught `KeyError: 'does-not-exist'` and a traceback. Exit is not a clean CLI error.
- **Expected:** print `not found` (or similar) to stderr and return a non-zero status.
- **Test:** `tests.test_redteam.DbCliRedteamTest.test_rt16_show_unknown_id_exits_cleanly`

### RT-17 — `export-otlp --header` without `=` crashes
- **Severity:** low
- **Repro:**
  ```sh
  python3 -m tracelite export-otlp --out /tmp/out.json --header nocolon
  ```
- **Actual:** `ValueError: dictionary update sequence element #0 has length 1; 2 is required` from `dict(h.split("=", 1) for h in args.header)`.
- **Expected:** print a usage error and return 2.
- **Test:** `tests.test_redteam.DbCliRedteamTest.test_rt17_export_header_without_equals_exits_cleanly`

### RT-18 — OTLP `/v1/traces` non-object JSON returns 500
- **Severity:** med
- **Repro:**
  ```sh
  curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:7411/v1/traces \
    -H 'Content-Type: application/json' --data '[1,2,3]'
  ```
- **Actual:** HTTP 500 `{"error": "internal error"}` (`AttributeError: 'list' object has no attribute 'get'` in `from_otlp`). A string `resourceSpans` also 500s.
- **Expected:** 400 for a body that is not an OTLP ExportTraceServiceRequest object.
- **Test:** `tests.test_redteam.HttpRedteamTest.test_rt18_otlp_non_object_body_returns_400`

## Attacks that held up

(Updated as testing continues.)
