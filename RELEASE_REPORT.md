# Release Report: tracelite v0.1.0

**Prepared:** 2026-12-29  
**Branch:** `cursor/release-v0.1.0-2fde`  
**Base:** `main`

## Summary

This report documents the v0.1.0 release preparation for tracelite, covering security fixes,
clean-clone verification, test additions, and release documentation.

---

## 1. Exposed Secret (GitGuardian Flag)

### What was found

**File:** `tests/fixtures/session.jsonl`, line 6  
**Commit:** `4f27600` (initial commit)  
**Kind:** OpenAI API key pattern (`sk-proj-...`)  

The test fixture contained a fake API key pattern in a mock tool output that simulates a bash
command result. While the value was test data (not a real credential), it matched the OpenAI
API key format and triggered secret scanners.

### What it protects

The pattern resembles an **OpenAI API key** (project-scoped, `sk-proj-` prefix). Matthew should:
1. Verify no real OpenAI API key was ever exposed (this appears to be test data)
2. If any doubt, rotate OpenAI API keys as a precaution

### Fix applied

Replaced the `sk-proj-...` pattern with `SECRET=fake_secret_value_abcd1234`, which:
- Still exercises the secret redaction logic (caught by the `ASSIGNMENT` pattern)
- Does not match any cloud provider key format
- Will not trigger GitGuardian or similar scanners

Updated `test_secrets_in_tool_output_are_redacted` to verify the new pattern is redacted.

### Options for the exposed value in git history

The original pattern remains in git history (commit `4f27600`). Options:

| Option | Tradeoff |
|--------|----------|
| **Do nothing** | The pattern was test data, not a real key. History shows the fix. Simplest option if no real key was exposed. |
| **git filter-repo / BFG** | Rewrites history, removes all copies. Requires force push, invalidates forks/clones, breaks links to old commits. |
| **GitHub cache purge** | After rewriting, contact GitHub Support to purge cached views. Adds delay. |
| **Mark resolved in GitGuardian** | If using GitGuardian, mark as false positive / resolved after verifying no real key was exposed. |

**Recommendation:** Verify the value was test data, then mark as resolved. No history rewrite
needed unless a real key was exposed.

---

## 2. Clean-Clone Check

### Commands run

```sh
rm -rf /tmp/tracelite-clean-test
mkdir -p /tmp/tracelite-clean-test
cd /tmp/tracelite-clean-test
git clone https://github.com/mxttwoods/tracelite.git --branch cursor/release-v0.1.0-2fde
cd tracelite

# Step 1: Check Python and import
python3 --version                              # Python 3.12.3
python3 -c "import tracelite"                  # OK

# Step 2: Follow README - import-pi
python3 -m tracelite import-pi
# Output: 0 sessions imported, 0 unchanged, 0 captured live (0 records, 0.0s)

# Step 3: Start server
export TRACELITE_DB=/tmp/tracelite-clean-test/test.db
python3 -m tracelite serve --port 7412 &
# Output: tracelite on http://127.0.0.1:7412  (db: /tmp/tracelite-clean-test/test.db)

# Step 4: Send sample trace
curl -X POST http://127.0.0.1:7412/api/ingest \
  -H "Content-Type: application/json" \
  -d '{"records": [
    {"type": "session", "id": "test-sess-1", "source": "clean-clone-test"},
    {"type": "trace", "id": "test-trace-1", "session_id": "test-sess-1", 
     "started_at": 1735500000000, "input": "Sample test prompt"},
    {"type": "span", "id": "sp-llm", "trace_id": "test-trace-1", "kind": "llm", 
     "seq": 1, "model": "test-model"},
    {"type": "trace", "id": "test-trace-1", "ended_at": 1735500005000, 
     "status": "ok", "output": "Sample response"}
  ]}'
# Output: {"ok": true, "written": 4}

# Step 5: Verify trace readable
curl http://127.0.0.1:7412/trace/test-trace-1.md
# Output: Markdown transcript with prompt and response

# Step 6: Test CLI
python3 -m tracelite show test-trace-1
# Output: Markdown transcript

# Step 7: Test annotation API
curl -X POST http://127.0.0.1:7412/api/annotations \
  -H "Content-Type: application/json" \
  -d '{"trace_id": "test-trace-1", "verdict": "pass", "note": "clean clone test"}'
# Output: {"ok": true}
```

### Result

**PASSED.** All README instructions work correctly. No changes needed.

---

## 3. Tests and Safety

### Test suite results

```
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

| Check | Result |
|-------|--------|
| Server binds to localhost by default | **PASSED** - `server.serve()` defaults to `host="127.0.0.1"` |
| SQL queries parameterized | **PASSED** - All user input uses `?` placeholders; one internal f-string uses an integer timestamp |
| Logs don't expose secrets | **PASSED** - Redaction applied to all content fields before storage |
| No real trace data in repo | **PASSED** - Only synthetic test fixtures |
| No personal info in repo | **PASSED** - Only author name in commits and docs (expected for open source) |
| No employer (Truliant) code/data | **PASSED** - No matches found in files or history |

---

## 4. Release Prep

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

## 5. What's Still Open

### Required before tagging

1. **Credential rotation** - Matthew should verify the GitGuardian-flagged pattern was test data
   and not a real OpenAI API key. If any doubt, rotate OpenAI keys.

2. **Merge this PR** - Review and merge `cursor/release-v0.1.0-2fde` into `main`.

### Optional

- History rewrite to remove the test fixture pattern (not recommended if it was test data)
- Mark the GitGuardian alert as resolved after verification

---

## 6. Commands to Tag v0.1.0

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
| `tests/test_tracelite.py` | Updated redaction test, added 11 new tests |
| `CHANGELOG.md` | Created |
| `docs/RELEASE_NOTES_v0.1.0.md` | Created |
| `RELEASE_REPORT.md` | Created (this file) |
