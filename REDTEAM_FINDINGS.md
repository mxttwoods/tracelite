# Red-team findings: tracelite `release/v0.1.0`

Target branch: `release/v0.1.0` at `87b57543804b89a2d4c98b746356dce68d69cd78`  
Red-team branch: `release/v0.1.0-redteam`  
Job stopped early on owner instruction. Only bugs reproduced by actually running them are listed as confirmed. Anything not finished is marked UNCONFIRMED.

Fake secrets used in repros: `FAKE_TEST_PW_abc123`, `sk-proj-FAKE_TEST_KEY_abcd1234efgh5678`.

---

## Confirmed findings

### RT-01 — Cross-origin POST / CSRF on state-changing endpoints

- **Severity:** high
- **Test:** `test_redteam.CsrfTest.test_cross_origin_annotate_is_rejected`, `test_redteam.CsrfTest.test_cross_origin_ingest_is_rejected`, `test_redteam.CsrfTest.test_cross_origin_annotations_api_is_rejected`
- **Repro:**
  1. Start the server on localhost.
  2. `POST /api/ingest` with a trace `csrf-t`.
  3. `POST /annotate/csrf-t` with `Origin: http://evil.example`, `Referer: http://evil.example/`, body `verdict=fail&note=csrf-from-evil&labels=pwned`.
  4. `POST /api/ingest` with `Origin: http://evil.example` and a new trace.
  5. `POST /api/annotations` with `Origin: http://evil.example`.
  6. Also observed: `POST /api/ingest` with `Content-Type: text/plain` and a JSON body succeeds.
- **Actual:** All three writes succeed (HTTP 200). Annotation stored `note=csrf-from-evil`, `labels=["pwned"]`. Ingest stored `from-evil`. No Origin/Referer/CSRF check exists in `server.py`.
- **Expected:** Cross-origin state-changing requests are rejected and do not write.

### RT-02 — Host header ignored; DNS-rebinding read of traces

- **Severity:** high
- **Test:** `test_redteam.HostHeaderTest.test_foreign_host_header_cannot_read_traces`
- **Repro:**
  1. Ingest trace `secret-run` with input `TOPSECRETPROMPT`.
  2. `GET /api/health` with `Host: evil.example`.
  3. `GET /trace/secret-run` with `Host: attacker.test`.
- **Actual:** Both return HTTP 200. The trace page body contains `TOPSECRETPROMPT`. A browser DNS-rebinding page could read local traces. Browser-based rebinding itself was not exercised; Host-header acceptance was.
- **Expected:** Requests whose Host is not the bound localhost name/address are rejected.

### RT-03 — Truncation before redaction leaks secrets in the kept tail

- **Severity:** high
- **Test:** `test_redteam.TruncationRedactionTest.test_password_split_across_truncation_tail_is_redacted`, `test_redteam.TruncationRedactionTest.test_openai_key_split_across_truncation_tail_is_redacted`
- **Repro:**
  1. `Policy("redacted", 100).apply(("D"*4000) + 'password = "FAKE_TEST_PW_abc123"', "input")`.
  2. Default limit 8000: place `password = "FAKE_TEST_PW_abc123"` so the kept tail starts after the word `password`.
  3. Default limit 8000: place `sk-proj-FAKE_TEST_KEY_abcd1234efgh5678` so the kept tail starts after `sk-`.
- **Actual:** Stored text contains `FAKE_TEST_PW_abc123` (for example `ssword = "FAKE_TEST_PW_abc123"`). The OpenAI key remainder `proj-FAKE_TEST_KEY_abcd1234efgh5678` remains. `Policy.apply` truncates first, then redacts the fragments.
- **Expected:** Secret values that survive truncation are still redacted, including fragments of keys/passwords.

### RT-04 — Secrets in cwd, session fields, span attrs, and annotation notes skip redaction

- **Severity:** high
- **Test:** `test_redteam.UnredactedFieldsTest.test_cwd_secrets_are_redacted_and_absent_from_markdown_and_otlp`, `test_redteam.UnredactedFieldsTest.test_span_attrs_secrets_are_redacted`, `test_redteam.UnredactedFieldsTest.test_session_fields_secrets_are_redacted`, `test_redteam.UnredactedFieldsTest.test_annotation_notes_secrets_are_redacted_in_markdown`
- **Repro:**
  1. Ingest a trace with `cwd=postgres://user:FAKE_TEST_PW_abc123@db/x`.
  2. Ingest a span with `attrs={"token": "FAKE_TEST_PW_abc123"}`.
  3. Ingest a session with `name=password=FAKE_TEST_PW_abc123` and `cwd=/tmp/sk-proj-FAKE_TEST_KEY_abcd1234efgh5678`.
  4. `add_annotation` with a note containing those fake secrets; render `review.transcript` and `otlp.to_otlp`.
- **Actual:** All of those values are stored unchanged. Markdown contains `- cwd: postgres://user:FAKE_TEST_PW_abc123@db/x` and the annotation note with both secrets. OTLP JSON contains `FAKE_TEST_PW_abc123` from cwd. Trace `input`/`output` redaction still works.
- **Expected:** Default `redacted` capture removes secrets from stored fields that are later shown or exported.

### RT-05 — `\b` word-boundary lets glued API keys skip redaction

- **Severity:** medium
- **Test:** `test_redteam.RedactionBypassTest.test_openai_key_glued_to_word_char_is_redacted`
- **Repro:** `redact.redact_secrets("A" + "sk-proj-FAKE_TEST_KEY_abcd1234efgh5678")`. Also observed with AWS, GitHub, JWT, and Anthropic patterns glued to a leading letter.
- **Actual:** Output is unchanged: `Ask-proj-FAKE_TEST_KEY_abcd1234efgh5678`.
- **Expected:** The key is redacted even when preceded by a word character.

### RT-06 — Encoded or obfuscated secrets bypass pattern redaction

- **Severity:** medium
- **Test:** `test_redteam.RedactionBypassTest.test_url_encoded_password_assignment_is_redacted`, `test_redteam.RedactionBypassTest.test_null_byte_inside_openai_key_is_redacted`, `test_redteam.RedactionBypassTest.test_zero_width_space_inside_openai_key_is_redacted`, `test_redteam.RedactionBypassTest.test_literal_unicode_escape_openai_key_is_redacted`, `test_redteam.RedactionBypassTest.test_base64_encoded_password_assignment_is_not_stored_recoverable`
- **Repro:**
  1. URL-encoded `password%20%3D%20%22FAKE_TEST_PW_abc123%22`.
  2. `sk-proj-FAKE_TEST\x00KEY_abcd1234efgh5678`.
  3. `sk-\u200bproj-FAKE_TEST_KEY_abcd1234efgh5678`.
  4. Literal `\u0073k-proj-FAKE_TEST_KEY_abcd1234efgh5678` (JSON-decoded `\u0073k-...` *was* redacted).
  5. Base64 of `password = "FAKE_TEST_PW_abc123"` ingested as trace input.
- **Actual:** Each form is stored/returned with the secret recoverable. Base64 blob is stored unchanged and decodes to the password assignment.
- **Expected:** Default redaction catches these recoverable encodings, or the capture policy documents and strips them.

### RT-07 — Malformed ingest JSON shapes return 500

- **Severity:** medium
- **Test:** `test_redteam.MalformedIngestTest.test_non_object_ingest_payload_returns_400`, `test_redteam.MalformedIngestTest.test_deeply_nested_json_array_returns_400_not_500`
- **Repro:** `POST /api/ingest` with bodies `null`, `[]`, `"hi"`, `{"records": null}`, `{"records": "abc"}`, `{"records": [1,2]}`, and `{"records":` + 200 nested `[` / `]`.
- **Actual:** HTTP 500 `{"error": "internal error"}`. Server stderr shows `AttributeError` / `TypeError`. Invalid JSON `not json` correctly returns 400.
- **Expected:** HTTP 400, no 500.

### RT-08 — Invalid query params return 500 and an HTML traceback

- **Severity:** medium
- **Test:** `test_redteam.QueryParamAndTracebackTest.test_invalid_days_returns_400_without_traceback`, `test_redteam.QueryParamAndTracebackTest.test_invalid_offset_returns_400_without_traceback`
- **Repro:** `GET /?days=abc`, `GET /traces?offset=abc`, `GET /insights?days=foo`, `GET /api/insights?days=nope`.
- **Actual:** HTTP 500. HTML body includes `Traceback` and `ValueError`. Verbose server log also prints the traceback.
- **Expected:** HTTP 400 and no traceback in the response.

### RT-09 — Invalid span `attrs` JSON crashes the trace HTML page

- **Severity:** medium
- **Test:** `test_redteam.AttrsCrashTest.test_invalid_span_attrs_do_not_crash_trace_page`
- **Repro:** Ingest a span with `attrs="NOT JSON"`, then `GET /trace/at` and `GET /trace/at.md`.
- **Actual:** HTML page returns 500 with a traceback (`JSONDecodeError`). Markdown transcript returned 200.
- **Expected:** Trace page renders without 500.

### RT-10 — `Content-Length: -1` hangs the request handler

- **Severity:** medium
- **Test:** `test_redteam.ContentLengthHangTest.test_content_length_minus_one_does_not_hang`
- **Repro:** Raw TCP `POST /api/ingest` with `Content-Length: -1` and body `{}`, leave the socket open, wait 1.5s.
- **Actual:** Client `TimeoutError`; no HTTP response. (`Content-Length: -5` returned 400; lengths over 64MB returned 400.)
- **Expected:** Immediate 400, no hang.

### RT-11 — Out-of-order close-then-open reverts a finished run to `running`

- **Severity:** medium
- **Test:** `test_redteam.OutOfOrderIngestTest.test_late_open_record_does_not_revert_closed_status`
- **Repro:** Ingest `{"type":"trace","id":"oo","ended_at":9,"status":"ok","output":"done"}`, then `{"type":"trace","id":"oo","input":"prompt","started_at":1,"status":"running"}`.
- **Actual:** Row ends as `status=running`, `input=prompt`, `output=done`. Spans arriving before their trace were stored; that part held.
- **Expected:** A later-arriving open record fills missing fields without reverting a completed status.

### RT-12 — Oversized integers return 500

- **Severity:** low
- **Test:** `test_redteam.OverflowInputTest.test_huge_started_at_returns_400_not_500`, `test_redteam.OverflowInputTest.test_huge_days_query_returns_400_not_500`
- **Repro:** `POST /api/ingest` with `started_at: 10**20`. `GET /?days=999999999999999999999`.
- **Actual:** Both return HTTP 500. Stderr shows `OverflowError: Python int too large to convert to SQLite INTEGER`.
- **Expected:** HTTP 400.

### RT-13 — CLI `show` of a missing trace prints a traceback

- **Severity:** low
- **Test:** `test_redteam.CliRobustnessTest.test_show_missing_trace_exits_cleanly_without_traceback`
- **Repro:** `TRACELITE_DB=<tmp>/a.db python3 -m tracelite show does-not-exist`
- **Actual:** Exit 1 and a `KeyError: 'does-not-exist'` traceback.
- **Expected:** Non-zero exit with a short error, no traceback.

### RT-14 — `export-otlp --header` without `=` prints a traceback

- **Severity:** low
- **Test:** `test_redteam.CliRobustnessTest.test_export_otlp_header_without_equals_exits_cleanly`
- **Repro:** `python3 -m tracelite export-otlp --out /tmp/o.json --header NOEQUALS`
- **Actual:** Exit 1 and `ValueError: dictionary update sequence element #0 has length 1; 2 is required`.
- **Expected:** Clean usage error, no traceback.

### RT-15 — Corrupt database crashes CLI/server with a traceback

- **Severity:** low
- **Test:** `test_redteam.CliRobustnessTest.test_corrupt_database_exits_cleanly_without_traceback`
- **Repro:** Write a non-SQLite file to `TRACELITE_DB`, run `python3 -m tracelite insights` and `python3 -m tracelite serve`.
- **Actual:** Both exit 1 with `sqlite3.DatabaseError: file is not a database` traceback. Serve never starts.
- **Expected:** Clean error that the database is unreadable, no traceback.

---

## UNCONFIRMED

These were in the attack plan but were not fully reproduced before the stop order. They are not claimed as bugs.

- **UNCONFIRMED: CLI `serve` restart against an existing DB.** Library restart is covered by the existing passing test `StartupTest.test_restart_with_existing_database_preserves_data`. A dedicated CLI double-`serve` probe was written, but its output was not captured in the run that later crashed, so that CLI path is unconfirmed.
- **UNCONFIRMED: read-only DB/directory as a product bug.** Observed: read-only DB *file* still served reads; ingest returned 500. Read-only *directory* made `insights`/`serve` exit with `OperationalError` / `unable to open database file`. Whether that is a bug versus expected failure was not decided with a failing test.
- **UNCONFIRMED: browser CSRF and browser DNS rebinding.** HTTP requests with foreign `Origin`/`Host` were reproduced; a real browser was not used.
- **UNCONFIRMED: `pwd=` assignments, AWS keys lowercased, passwords with spaces, private-key BEGIN without END.** Observed as redaction misses in a probe, but no failing tests were added before stop.
- **UNCONFIRMED: `import-pi --dir` pointing at a missing path returns success with 0 imports.** Observed exit 0; not classified with a test.
- **UNCONFIRMED: `--db` after the subcommand is rejected by argparse.** Observed usage error; may be intended CLI layout.

---

## Attacks that held up (no bug found)

- Default bind is `127.0.0.1` (CLI `serve --port 17411` listened on `127.0.0.1:17411` only).
- Stored XSS in trace fields, search reflection, annotation notes, and taxonomy labels: payloads were HTML-escaped.
- Path traversal on `/trace/...`, encoded dots/slashes, and `/../../etc/passwd`: 404, no file contents.
- SQL injection via search/filter params: queries stayed parameterized. No FTS/`MATCH` surface exists. `%` in `q` is a LIKE wildcard, not injection.
- Invalid JSON body returns 400.
- 1MB trace input is accepted and truncated.
- Duplicate ids upsert; spans can arrive before their trace.
- JSON `\u0073k-...` decoded on ingest is redacted.
- Plain OpenAI/AWS/GitHub/Slack/JWT/Bearer/URL-credential/private-key patterns with normal separators are redacted.
- Verbose server logs did not contain the fake ingest secrets; a JSON 400 error body did not echo the fake key.
- Existing DB restart at the library/unittest level preserves data.
- Python 3.9.25: existing 27 tests passed; imports, `serve`, ingest, and redaction worked.
- Fresh venv `pip install` of the tree, then README-style `import-pi` / `serve` / ingest / markdown: worked.
- Existing suite: 27 tests OK on Python 3.12.3 and 3.9.25.

---

## Not completed before stop

- No further attacks after the stop order.
- Real-browser CSRF/XSS/DNS-rebinding.
- 64MB-class ingest bodies.
- Exhaustive OTLP malformed payloads beyond a few shapes (`[]` → 500 was observed; not given its own finding/test before stop).
- `watch-pi`, negative ports, and remaining CLI oddities.
- Markdown fence breakout (` ``` ` inside tool output) was printed but not classified with a test.
- README path that uses only `python3 -m tracelite` without pip was only version-checked after the venv install, not a full second clean clone.
