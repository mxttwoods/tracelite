# tracelite

A local trace store for coding agents. It captures every run of [pi](https://pi.dev) (or anything
that speaks OTLP/HTTP JSON), shows you where runs go wrong, and gives you a review workflow to
turn that into fixes. One Python process, one SQLite file, standard library only.

It's for when you want what Langfuse gives you but can't run Langfuse yet. The data maps onto
the OpenTelemetry GenAI conventions, so when your team does adopt a platform, `tracelite
export-otlp` is the intended way to move your history. That export is unverified against
Langfuse and Phoenix.

Background and the tool comparison: [docs/RESEARCH.md](docs/RESEARCH.md).

![Overview of seeded demo traces](docs/overview.png)

![Run detail for a seeded demo trace](docs/run-detail.png)

## Quick start

```sh
git clone https://github.com/mxttwoods/tracelite.git && cd tracelite
python3 -m tracelite import-pi        # backfill from ~/.pi/agent/sessions
python3 -m tracelite serve            # http://127.0.0.1:7411
```

Requires Python 3.9+. Nothing to `pip install`. With no pi session files, `import-pi` exits 0 and
reports zero sessions; the UI then says there are no runs yet. To get a `tracelite` command, run
`uv tool install .` or `pipx install .`.

Live capture from pi (exact tool durations, time to first token, HTTP errors, aborted runs):

```sh
pi install git:github.com/mxttwoods/tracelite     # or: pi -e ./pi-extension/tracelite.ts
```

Keep the server running (`tracelite serve`) while you work. If it isn't running, pi is
unaffected and the extension shows `tracelite offline` in the footer; `import-pi` backfills later.

## What you get

**Overview**: runs, model calls, tool error rate, cache hit rate, list-price cost, runs per day,
and a per-model table (calls, errors, cache hit, time to first token, latency, cost).

**Runs**: search across prompts, answers, tool arguments and tool output; filter by status,
model, review verdict or session.

**Run detail**: the prompt, a timeline of every model and tool call, each step's input and
output, your next message in the session (flagged if it looks like a correction), a Markdown
transcript to paste into an agent, and the review form.

**Insights**: rules that point at runs worth reading, each with the evidence:

| Rule | Looks for |
|---|---|
| tool_failures | tools that fail often (bad descriptions, broken extensions) |
| failing_commands | the same shell command failing across runs: add it to AGENTS.md |
| repeated_calls | identical tool calls 3+ times in a run (loops) |
| corrections | runs followed by "no", "wrong", "undo", "that didn't work"… |
| aborted_runs | runs you stopped with Escape |
| cache_efficiency | models with a low prompt-cache hit rate |
| context_pressure | runs past 150k tokens of context; very large tool outputs |
| provider_errors | model calls that failed, grouped by message |
| expensive_runs, long_runs, slow_tools | outliers |

**Review and Taxonomy**: the error analysis loop from Hamel Husain and Shreya Shankar. The review
queue puts likely failures first and mixes in random runs. For each run, mark pass or fail, write
one sentence on the first thing that went wrong, and add labels. The Taxonomy page counts labels,
lists failures you haven't labeled yet, and builds a prompt you can give any model to propose
categories from your notes.

From inside pi:

```
/trace                         link to the last run
/trace good                    mark it pass
/trace bad wrong file #scope   mark it fail, with a note and a label
```

## Privacy

Everything stays on your machine. The server binds to 127.0.0.1 and has no authentication: don't
expose it. What's stored is set by `TRACELITE_CAPTURE` on the server:

| Value | Stored |
|---|---|
| `redacted` (default) | everything, with API keys, tokens, passwords, private keys and URL credentials replaced by `[REDACTED:…]` |
| `metadata` | timings, tokens, cost, model, tool names and statuses, and redacted error messages. No prompts, outputs or tool I/O. |
| `full` | everything, unredacted |

Each text field is cut to `TRACELITE_MAX_CHARS` (default 8000), keeping the start and end. The
database is `~/.tracelite/traces.db` (`TRACELITE_DB` or `--db` to change it). Redaction is pattern
based and will miss things; treat the database like your shell history.

## Commands

```
tracelite serve [--port 7411] [--watch-pi 60]   UI and API; --watch-pi re-imports session files
tracelite import-pi [--force]                   backfill from pi session files (idempotent)
tracelite insights [--days 30] [--json]         print recommendations
tracelite show <trace-id>                       a run as Markdown
tracelite cluster-prompt                        prompt for grouping your failure notes
tracelite export-otlp --endpoint URL [--header K=V] [--days N] [--no-content] [--out file.json]
```

### Moving to Langfuse, Phoenix or a collector

`export-otlp` is unverified against Langfuse and Phoenix. It sends OTLP/HTTP JSON with `gen_ai.*`
attributes plus the `langfuse.*` attributes Langfuse reads (session id, observation type, input and
output). The payload is tested only by round-tripping through tracelite's own receiver. It has not
been run against a live Langfuse or a live Phoenix, so check the result before you trust it.

Langfuse accepts HTTP/JSON at `/api/public/otel/v1/traces`; check [its OpenTelemetry docs](https://langfuse.com/integrations/native/opentelemetry)
for the auth headers your version needs. Use `--out file.json` to inspect the payload first and
`--no-content` to send metadata only.

### Sending from other apps

`POST /v1/traces` accepts OTLP/HTTP JSON (`OTEL_EXPORTER_OTLP_PROTOCOL=http/json`). Spans with
`gen_ai.operation.name` of `chat` or `execute_tool` become model and tool steps; the root span
becomes the run. Protobuf is not supported.

`POST /api/ingest` takes tracelite's own records, which is what the pi extension sends:

```json
{"records": [
  {"type": "session", "id": "s1", "source": "my-agent", "cwd": "/repo"},
  {"type": "trace", "id": "t1", "session_id": "s1", "started_at": 1765000000000, "input": "fix the bug"},
  {"type": "span", "id": "t1-1", "trace_id": "t1", "kind": "llm", "seq": 1, "model": "m", "input_tokens": 900,
   "cache_read": 8000, "output_tokens": 40, "cost": 0.004, "started_at": 1765000000000, "ended_at": 1765000002000},
  {"type": "span", "id": "t1-2", "trace_id": "t1", "parent_id": "t1-1", "kind": "tool", "seq": 2, "name": "bash",
   "input": "{\"command\": \"npm test\"}", "output": "...", "status": "error"},
  {"type": "trace", "id": "t1", "ended_at": 1765000009000, "status": "ok", "output": "Fixed."}
]}
```

Records with the same id merge: later records fill in fields, so you can open a run and close it
in separate posts. `POST /api/annotations` takes `{"trace_id", "verdict": "pass"|"fail", "note",
"labels": []}`.

## How it maps pi onto traces

- One **trace** per prompt (or per extension message that starts a new run), ending when pi
  settles. Status is `ok`, `error` (last model call failed) or `aborted` (you pressed Escape).
- One **llm span** per model request, with uncached input, cache read and write, output tokens,
  pi's computed cost, stop reason, and (live only) time to first token and HTTP errors before success.
- One **tool span** per tool execution, under the model call that requested it, with arguments,
  result and the tool's own measured duration. Nested calls (codemode, subagents) hang under
  their parent tool.
- Imported sessions have approximate timings (pi writes when an entry was saved, not when a step
  started). Once the extension has seen a session, the importer leaves it alone.

Costs are pi's list-price calculation. For subscription providers they are notional.

## Development

```sh
python3 -m unittest discover -s tests
```

Layout: `db.py` (schema, upserts, capture policy hook), `redact.py`, `pi_import.py`,
`insights.py` (one function per rule), `review.py` (queue, taxonomy, transcript), `otlp.py`,
`server.py` (HTTP and HTML), `cli.py`, and `pi-extension/tracelite.ts`.

## License

MIT
