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

## Attacks that held up

(Updated as testing continues.)
