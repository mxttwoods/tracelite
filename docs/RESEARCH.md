# Research: tracing coding agents without a platform team

Written December 2026, before building tracelite. The question: I use coding agents (mostly
[pi](https://pi.dev)) every day and want to start collecting traces so I can learn where they
go wrong. At work I can't stand up Langfuse yet. What should I use, and what is worth building?

## Short answer

- **Start collecting now, locally, in a format you can move later.** The OpenTelemetry GenAI
  semantic conventions are the closest thing to a standard, and Langfuse, Phoenix and most
  collectors accept OTLP. Store your traces so they map onto those names, and the day your team
  adopts a platform you can replay your history into it.
- **Traces only pay off when you read them.** The proven method is error analysis (Husain and
  Shankar): read runs, note the first thing that went wrong, group the notes into failure
  categories, fix the biggest category. Dashboards and automatic scores come after that.
- **Most existing tools do one half.** Platforms (Langfuse, Phoenix, Opik, MLflow) have evals and
  annotation but need a server. Local session viewers (agentsview, ClaudeScope, AgentLens) run
  anywhere but are viewers: no review workflow, and only agentsview reads pi. tracelite fills the
  gap: a zero-dependency local store with a pi extension, a review queue and failure taxonomy,
  rule-based recommendations, and OTLP export for when you graduate.

## What "tracing an agent" means

A **trace** is one unit of work: for a coding agent, one prompt and everything it caused. Inside it
are **spans** (Langfuse calls them observations), each a timed step: a model call (a *generation*,
with tokens, cost and latency) or a tool call (with arguments, result, and whether it failed).
Traces group into **sessions** (one conversation). **Scores** or annotations attach judgments to a
trace: a human pass/fail, a label, or an automatic evaluator's output.

The OpenTelemetry GenAI conventions name these as an `invoke_agent` span containing `chat` spans
(model calls) and `execute_tool` spans, with attributes such as `gen_ai.provider.name`,
`gen_ai.request.model`, `gen_ai.usage.input_tokens`, `gen_ai.usage.cache_read.input_tokens`,
`gen_ai.tool.name`, `gen_ai.tool.call.arguments` and `gen_ai.conversation.id`. The conventions are
still marked *Development*, and prompt and tool content is opt-in by design
([spec repo](https://github.com/open-telemetry/semantic-conventions-genai)).

## The tools

### Platforms (server, UI, evals)

| | License | Runs on | Local footprint | Ingest | Notes |
|---|---|---|---|---|---|
| **Langfuse** | MIT core, some enterprise features | Postgres + ClickHouse + Redis + S3, web + worker containers | Heavy: docs list ~2 CPU / 8 GiB for ClickHouse alone | SDKs; OTLP over HTTP/JSON and HTTP/protobuf (no gRPC) | The reference for traces, sessions, scores, annotation queues, datasets, prompt management. Production self-hosting is a real ops project. |
| **Arize Phoenix** | Elastic License 2.0 (source-available) | One container or `pip install`; SQLite by default, Postgres for production | Light | OTLP on `/v1/traces` (port 6006) or gRPC 4317; OpenInference conventions | The easiest real platform to run locally. ELv2 only bars offering it as a hosted service. |
| **Opik** (Comet) | Apache-2.0 | Docker stack | Medium | SDKs, OTel | Tracing, annotation, playground, evals. |
| **MLflow tracing** | Apache-2.0 | `mlflow server`, SQLite works | Light | OTel-based | Good if your org already runs MLflow. |
| **Laminar** | Apache-2.0 | Docker stack | Medium | OTel-native | Newer, less track record. |
| **Helicone** | Apache-2.0 | Proxy/gateway | Medium | Sits between client and provider | Captures model calls only, not tool steps, so weak for agents. |
| **LangSmith, Braintrust** | Proprietary | Hosted (self-host is enterprise) | n/a | SDKs, OTel | Not an option without procurement. |

### Pi-specific tracing extensions (all send to Langfuse or an OTel collector)

- **[@narumitw/pi-otel](https://www.npmjs.com/package/@narumitw/pi-otel)** (MIT): exports
  `pi.trace > pi.attempt > pi.turn > pi.llm` and tool spans as OTLP/HTTP **protobuf** to a
  collector or Langfuse. Metadata-only by default (`captureContent: false`). The most careful of
  the group: it separates attempts (retries) from the run's outcome and records compactions.
- **[edxeth/pi-langfuse](https://github.com/edxeth/pi-langfuse)** (MIT): Langfuse SDK, capture
  policies from `metadata-only` to `full-debug` (default `full-debug`), redaction on by default,
  optional local JSONL raw traces, `/langfuse-init` to start a local Langfuse.
- **[harshav167/omp-langfuse](https://github.com/harshav167/omp-langfuse)**: targets oh-my-pi, not
  pi; detailed prompt-cache diagnostics; writes unredacted raw request logs locally by default.

These are good if you have a Langfuse or collector to point at. None helps when you don't.

### Local session viewers (read the agent's own log files)

- **[agentsview](https://github.com/kenn-io/agentsview)** (MIT, Go + Svelte, SQLite): supports
  50+ agents **including pi** (`~/.pi/agent/sessions/`). Full-text and semantic search, cost and
  activity dashboards, tool sequences that follow errors and retries, `session diagnose`. No human
  labeling, evals or recommendations. If you only want to browse history, use this.
- **[ClaudeScope](https://liuziyu77.github.io/ClaudeScope/)** (MIT, Python): Claude Code only.
  Timeline, token growth, a Failures view, tool latency profile, redacted HTML reports.
- **[AgentLens](https://github.com/QJ-Chen/agentlen)** (MIT, FastAPI + React, SQLite): Claude Code and
  Codex only. Session inspector, token accounting, favorites.

Others in the same space: agentgraphed, claude-code-dashboard, Claude Session Analytics.

### Agents that emit their own telemetry

Claude Code exports OpenTelemetry metrics and log events (`claude_code.user_prompt`,
`claude_code.api_request`, `claude_code.tool_result`, …) when `OTEL_LOGS_EXPORTER=otlp`, over
`grpc`, `http/json` or `http/protobuf`. Request bodies are off by default
([docs](https://code.claude.com/docs/en/monitoring-usage)). These are log events rather than spans,
so they need a mapping step; tracelite does not ingest them yet.

## What to collect, and what not to

Collect by default: timestamps and durations, model and provider, token counts including cache
reads and writes, cost, stop reason, tool name, tool success or failure, error messages, the working
directory, and the session id. That alone answers most cost, latency, and reliability questions.

Content (prompts, responses, tool arguments and output) is what makes error analysis possible, and
it is also what leaks secrets and source code. Every serious tool makes it a policy: the OTel spec
makes it opt-in, pi-otel defaults to off, pi-langfuse defaults to on with redaction. For a local,
single-user store, keeping content with secret redaction is a reasonable default; anything that
leaves the machine should default to metadata only.

## How people actually learn from traces

From Hamel Husain and Shreya Shankar's evals guidance and the Langfuse error-analysis cookbook:

1. Gather a representative sample of runs.
2. **Open coding**: read each run and write a free-text note on the *first* thing that went wrong.
   Later failures usually cascade from it. Do the first 30 or so yourself; don't delegate this to a
   model, because reading is how you find failure types you didn't expect.
3. **Axial coding**: group the notes into a failure taxonomy and count each category. This is the
   step that tells you what to fix. A model can propose groupings once you have notes; you check
   them.
4. Repeat until new runs stop producing new categories (roughly 100 diverse runs).
5. Only then write automatic evaluators, for the categories you found.

Sampling matters: review runs that look suspicious (errors, aborted runs, your own corrections), but
also random runs, or you only ever find the failures your filters already know about.

Research on coding-agent trajectories points the same way: failures tend to start early in a run and
are mostly reasoning or understanding errors rather than tool crashes
([arXiv 2511.00197](https://arxiv.org/abs/2511.00197),
[arXiv 2509.13941](https://arxiv.org/html/2509.13941v1)). Automatic signals find where to look; a
person still has to say what went wrong.

## Cheap signals that predict a bad run

These need no model and no labeling, and are what tracelite's insights use:

- **You stopped it** (Escape) or **your next message corrects it** ("no", "wrong", "undo", "that
  didn't work"). The best free failure labels you have.
- **The same tool call repeated** with identical arguments in one run (loops).
- **One shell command failing across many runs**: the agent doesn't know how this project runs it.
  Fix with one line in AGENTS.md.
- **Tool error rate by tool**, which often reveals a misleading tool description or a broken
  extension.
- **Prompt-cache hit rate per model**: coding agents resend the whole conversation every turn, so a
  low hit rate is a direct cost and latency problem.
- **Context size per run** and **very large tool outputs**.
- **Provider errors** grouped by message (rate limits, unavailable models, paused endpoints).

## Decision

Build tracelite:

- Python standard library only, SQLite, one process, `127.0.0.1`. Nothing to approve at work
  beyond copying a folder; runs on the system Python 3.9 on macOS.
- Two ways in: a small pi extension (live capture with exact tool durations, time to first token,
  HTTP errors, aborts, and a `/trace good|bad` command), and an importer for pi's session files so
  there is useful data on day one.
- Data shaped like the OTel GenAI conventions, with an `export-otlp` command (HTTP/JSON, which
  Langfuse accepts) and an OTLP/HTTP JSON receiver at `/v1/traces`.
- A review queue, notes and labels, a failure taxonomy page, and a prompt for model-assisted
  grouping: the error analysis loop above.
- Rule-based insights for the cheap signals, each linked to the runs behind it.

Not building (yet): LLM-as-judge evaluators, datasets and experiments, prompt management,
multi-user auth, protobuf OTLP. Those are reasons to move to Langfuse or Phoenix, and the export
path is there for that day.

## Sources

- Langfuse self-hosting: https://langfuse.com/self-hosting and production checklist https://langfuse.com/resources/engineering/self-hosted-langfuse-production-checklist
- Langfuse OpenTelemetry ingestion: https://langfuse.com/integrations/native/opentelemetry
- Langfuse data model: https://langfuse.com/docs/observability/data-model ; scores https://langfuse.com/docs/evaluation/scores/data-model
- Phoenix license and architecture: https://arize.com/docs/phoenix/self-hosting/license , https://arize.com/docs/phoenix/self-hosting/architecture
- OpenTelemetry GenAI conventions: https://github.com/open-telemetry/semantic-conventions-genai
- pi-otel: https://www.npmjs.com/package/@narumitw/pi-otel ; pi-langfuse: https://github.com/edxeth/pi-langfuse ; omp-langfuse: https://github.com/harshav167/omp-langfuse
- agentsview: https://github.com/kenn-io/agentsview ; ClaudeScope: https://liuziyu77.github.io/ClaudeScope/ ; AgentLens: https://github.com/QJ-Chen/agentlen
- Claude Code monitoring: https://code.claude.com/docs/en/monitoring-usage
- Error analysis: https://hamel.dev/blog/posts/evals-faq/why-is-error-analysis-so-important-in-llm-evals-and-how-is-it-performed.html ; https://langfuse.com/guides/cookbook/error-analysis-llm-applications
- Coding-agent failure studies: https://arxiv.org/abs/2511.00197 , https://arxiv.org/html/2509.13941v1 , https://arxiv.org/pdf/2503.12374
- Tool comparisons (secondary): https://posthog.com/blog/best-open-source-llm-observability-tools , https://resources.rework.com/tools/ai-data-infra/best-langfuse-alternatives
