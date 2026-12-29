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

## Attacks that held up

(Updated as testing continues.)
