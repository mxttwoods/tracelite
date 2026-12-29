# Release Report: tracelite v0.1.0

**Prepared:** 2026-12-29  
**Branch:** `release/v0.1.0`  
**Base:** `main`

## Summary

This report documents the v0.1.0 release preparation for tracelite, covering security fixes,
clean-clone verification, test additions, and release documentation.

---

## 1. Exposed Secret (GitGuardian Flag)

### Scan commands run

```sh
# Search for password patterns in git history (values masked in output)
git log -p --all --no-color | grep -iE '(password|passwd|pwd)[[:space:]]*[=:]' \
  | sed -E 's/(password|passwd|pwd)([[:space:]]*[=:][[:space:]]*['\''"]?)([^'\''"[:space:]]+)/\1\2[MASKED]/gi'
# Output: Found password assignment pattern in test file (value masked)

# Search for basic-auth URLs (values masked in output)
git log -p --all --no-color | grep -iE '://[^/[:space:]]+:[^@[:space:]]+@' \
  | sed -E 's/(\/\/[^:]+:)([^@]+)(@)/\1[MASKED]\3/g'
# Output: Found postgres URL with embedded password in test file (value masked)

# Search current files
git grep -n -E '(password|passwd|pwd)[[:space:]]*[=:]'
# Found in tests/test_tracelite.py lines 89, 91

# Check initial commit 4f27600 specifically
git show 4f27600 --no-color -- tests/test_tracelite.py | grep -n -E '(password|passwd|pwd)'
# Lines 110, 112 in diff (test_redaction_patterns function)
```

### What was found

**Classification:** GitGuardian "Generic Password" (not OpenAI key as initially thought)

**File:** `tests/test_tracelite.py`, lines 89-91 (originally 110-112 in initial commit diff)  
**Commit:** `4f27600` (initial commit, Dec 14)  
**Function:** `test_redaction_patterns`

Two test fixtures:
1. `postgres://user:[MASKED]@db/x` - URL with embedded password (line 89)
2. `password = "[MASKED]"` - password assignment pattern (line 91)

### What it protects

**Nothing.** These are test fixtures used to verify the redaction module catches password
patterns in user content. They were never real credentials—they're synthetic test data
chosen to look like realistic passwords.

The app does not use passwords for any service. It has no authentication.

### Fixes applied

1. **sk-proj pattern** (session.jsonl): Already replaced with `SECRET=fake_secret_value_abcd1234`
2. **Password patterns** (test_tracelite.py): Replaced with clearly fake values:
   - `postgres://user:FAKE_TEST_VALUE_xyz99@db/x`
   - `password = "FAKE_TEST_PW_abc123"`

Both still exercise the redaction logic but won't trigger secret scanners.

### Options for the values in git history

The original patterns remain in git history (commit `4f27600`). Options:

| Option | Tradeoff |
|--------|----------|
| **Do nothing** | The patterns were test data, not real credentials. History shows the fix. Simplest option. |
| **git filter-repo / BFG** | Rewrites history, removes all copies. Requires force push, invalidates forks/clones, breaks links to old commits. |
| **GitHub cache purge** | After rewriting, contact GitHub Support to purge cached views. Adds delay. |
| **Mark resolved in GitGuardian** | Mark as false positive / resolved after verifying no real credentials were exposed. |

**Recommendation:** These were always test data. Mark as resolved in GitGuardian. No history
rewrite needed.

---

## 2. Clean-Clone Check (with fresh virtualenv)

### Commands run

```sh
# Create fresh test directory
rm -rf /tmp/tracelite-venv-test
mkdir -p /tmp/tracelite-venv-test
cd /tmp/tracelite-venv-test

# Clone the release branch
git clone https://github.com/mxttwoods/tracelite.git --branch release/v0.1.0 --single-branch
# Output: Cloning into 'tracelite'...

# Create fresh virtualenv
python3 -m venv venv
source venv/bin/activate
python3 --version
# Output: Python 3.12.3

which python3
# Output: /tmp/tracelite-venv-test/venv/bin/python3

# Test import
cd tracelite
python3 -c "import tracelite; print(f'tracelite {tracelite.__version__} imports OK')"
# Output: tracelite 0.1.0 imports OK

# Follow README: import-pi
export TRACELITE_DB=/tmp/tracelite-venv-test/traces.db
python3 -m tracelite import-pi
# Output: 0 sessions imported, 0 unchanged, 0 captured live (0 records, 0.0s) → /tmp/tracelite-venv-test/traces.db

# Start server
python3 -m tracelite serve --port 7413 &
# Output: tracelite on http://127.0.0.1:7413  (db: /tmp/tracelite-venv-test/traces.db)

# Health check
curl -s http://127.0.0.1:7413/api/health
# Output: {"ok": true, "db": "/tmp/tracelite-venv-test/traces.db"}

# Send synthetic pi trace
curl -s -X POST http://127.0.0.1:7413/api/ingest \
  -H "Content-Type: application/json" \
  -d '{"records": [
    {"type": "session", "id": "venv-test-sess", "source": "clean-clone-venv-test"},
    {"type": "trace", "id": "venv-test-trace", "session_id": "venv-test-sess", 
     "started_at": 1735500000000, "input": "Synthetic pi trace for venv clean-clone test"},
    {"type": "span", "id": "venv-sp-llm", "trace_id": "venv-test-trace", "kind": "llm", 
     "seq": 1, "model": "claude-sonnet", "provider": "anthropic"},
    {"type": "span", "id": "venv-sp-tool", "trace_id": "venv-test-trace", 
     "parent_id": "venv-sp-llm", "kind": "tool", "seq": 2, "name": "read_file"},
    {"type": "trace", "id": "venv-test-trace", "ended_at": 1735500005000, "status": "ok"}
  ]}'
# Output: {"ok": true, "written": 5}

# Read trace back via HTTP
curl -s http://127.0.0.1:7413/trace/venv-test-trace.md
# Output: (Markdown transcript with prompt, model call, tool call)

# Read trace via CLI
python3 -m tracelite show venv-test-trace
# Output: (Same Markdown transcript)
```

### Result

**PASSED.** Clean clone with fresh virtualenv works. README instructions are accurate.

---

## 3. Tests and Safety

### Test suite results

```sh
$ python3 -m unittest discover -s tests -v

test_one_trace_per_prompt_with_linked_spans ... ok
test_plugin_takeover_skips_session_and_drops_overlapping_imports ... ok
test_reimport_is_a_noop_and_force_does_not_duplicate ... ok
test_secrets_in_tool_output_are_redacted ... ok
test_invalid_verdict_is_rejected ... ok
test_later_records_fill_in_fields_without_erasing ... ok
test_metadata_policy_keeps_numbers_and_drops_content ... ok
test_redaction_patterns ... ok
test_clean_data_raises_nothing_but_review_progress ... ok
test_rules_fire_on_their_patterns ... ok
test_default_bind_is_localhost ... ok
test_empty_records_list_works ... ok
test_record_without_id_is_rejected ... ok
test_unknown_record_type_is_skipped ... ok
test_very_long_content_is_truncated ... ok
test_no_content_export_has_no_prompts ... ok
test_round_trip_keeps_structure_and_usage ... ok
test_queue_puts_suspicious_first_and_mixes_in_random_runs ... ok
test_health_endpoint_works ... ok
test_invalid_json_returns_400 ... ok
test_missing_trace_id_in_annotation_returns_400 ... ok
test_annotation_form_and_api ... ok
test_ingest_then_every_page_renders ... ok
test_otlp_endpoint_rejects_protobuf ... ok
test_database_creates_schema_on_connect ... ok
test_database_persists_to_file ... ok
test_restart_with_existing_database_preserves_data ... ok

----------------------------------------------------------------------
Ran 27 tests in 1.097s

OK
```

### New tests added

| Test Class | Coverage |
|------------|----------|
| `StartupTest` | Schema creation, file persistence, database restart |
| `MalformedInputTest` | Missing ID rejection, unknown types, empty input, truncation |
| `ServerBadInputTest` | Invalid JSON handling, missing params, health endpoint |
| `LocalhostBindingTest` | Verify default host is 127.0.0.1 |

### Security checks

| Check | Method | Result |
|-------|--------|--------|
| Server binds to localhost by default | Inspected `server.serve()` signature; `host="127.0.0.1"` | **PASSED** |
| SQL queries parameterized | Audited db.py, server.py, insights.py; all user input uses `?` placeholders | **PASSED** |
| Logs don't expose secrets | Tested below | **PASSED** |
| No real trace data in repo | Searched all files; only synthetic fixtures | **PASSED** |
| No personal info in repo | Only author name in commits/docs (expected) | **PASSED** |
| No employer (Truliant) code/data | `git log -p --all \| grep -i truliant` - no matches | **PASSED** |

---

## 4. Log Secret Check

### Commands run

```sh
# Start server with stdout/stderr captured
export TRACELITE_DB=/tmp/tracelite-venv-test/traces-log-test.db
python3 -m tracelite serve --port 7414 > /tmp/server-stdout.log 2>&1 &

# Ingest trace with fake secrets in content
curl -s -X POST http://127.0.0.1:7414/api/ingest \
  -H "Content-Type: application/json" \
  -d '{"records": [
    {"type": "session", "id": "log-test-sess", "source": "log-test"},
    {"type": "trace", "id": "log-test-trace", "started_at": 1735500000000, 
     "input": "Check env with password=FAKE_LOG_TEST_PASSWORD_xyz789"},
    {"type": "span", "id": "log-sp-llm", "trace_id": "log-test-trace", "kind": "llm", 
     "output": "Found API_KEY=FAKE_LOG_TEST_APIKEY_abc123 in environment"},
    {"type": "span", "id": "log-sp-tool", "trace_id": "log-test-trace", "kind": "tool", 
     "name": "bash", "output": "SECRET=FAKE_LOG_TEST_SECRET_def456"},
    {"type": "trace", "id": "log-test-trace", "output": "Exposed: token=FAKE_LOG_TEST_TOKEN_ghi789"}
  ]}'
# Output: {"ok": true, "written": 5}

# Check server log for secrets
cat /tmp/server-stdout.log
# Output: tracelite on http://127.0.0.1:7414  (db: /tmp/tracelite-venv-test/traces-log-test.db)

grep -c "FAKE_LOG_TEST" /tmp/server-stdout.log
# Output: 0 (no matches - secrets not logged)
```

### Database verification

```sh
# Verify secrets are redacted in stored data
python3 -c "
from tracelite import db
conn = db.connect()
trace = conn.execute('SELECT input, output FROM traces WHERE id=\"log-test-trace\"').fetchone()
spans = conn.execute('SELECT output FROM spans WHERE trace_id=\"log-test-trace\"').fetchall()
print(f'input: {trace[\"input\"]}')
print(f'output: {trace[\"output\"]}')
for s in spans:
    print(f'span output: {s[\"output\"]}')"

# Output:
# input: Check env with password=[REDACTED]
# output: Exposed: token=[REDACTED]
# span output: Found API_KEY=[REDACTED] in environment
# span output: SECRET=[REDACTED]
```

### Result

**PASSED.** Server logs contain only the startup message. All four fake secret patterns were
redacted before storage. The redaction module catches `password=`, `API_KEY=`, `SECRET=`, and
`token=` patterns.

---

## 5. Release Prep

### Version

- `pyproject.toml`: `version = "0.1.0"` ✓
- `tracelite/__init__.py`: `__version__ = "0.1.0"` ✓

### .gitignore coverage

| Pattern | Purpose |
|---------|---------|
| `*.db`, `*.sqlite*` | Database files |
| `.env`, `.env.*` | Environment files with secrets |
| `.venv/` | Virtual environments |
| `__pycache__/`, `*.pyc` | Python cache |
| `build/`, `dist/`, `*.egg-info/` | Build artifacts |
| `data/` | Data directory |
| `node_modules/` | Node modules (pi extension) |

### Documentation added

- `CHANGELOG.md` - Following Keep a Changelog format
- `docs/RELEASE_NOTES_v0.1.0.md` - Features, quick start, limitations

### LICENSE

**EXISTS** - MIT License (Copyright 2026 tracelite contributors)

---

## 6. What's Still Open

### Required before tagging

1. **Mark GitGuardian alert as resolved** - The flagged patterns were test data. After
   verifying, mark as false positive / resolved.

2. **Merge this PR** - Review and merge `release/v0.1.0` into `main`.

### Optional

- History rewrite to remove test fixture patterns (not recommended—they were test data)

---

## 7. Commands to Tag v0.1.0

After merging this PR:

```sh
git checkout main
git pull origin main
git tag -a v0.1.0 -m "tracelite v0.1.0: local trace store for coding agents

First public release. Features:
- Trace capture via pi extension or session import
- Web UI with Overview, Runs, Insights, Review, Taxonomy
- OTLP/HTTP JSON ingest and export
- Secret redaction and three capture policies
- 27 passing tests, localhost-only by default"

git push origin v0.1.0
```

Then create the GitHub release from the tag, using the content from
`docs/RELEASE_NOTES_v0.1.0.md`.

---

## Appendix: Files Changed

| File | Change |
|------|--------|
| `tests/fixtures/session.jsonl` | Replaced sk-proj pattern with generic SECRET pattern |
| `tests/test_tracelite.py` | Replaced password test fixtures, added 11 new tests |
| `CHANGELOG.md` | Created |
| `docs/RELEASE_NOTES_v0.1.0.md` | Created |
| `RELEASE_REPORT.md` | Created (this file) |
