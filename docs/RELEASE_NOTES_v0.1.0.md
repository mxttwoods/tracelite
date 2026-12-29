# Release Notes: tracelite v0.1.0

**Released:** 2026-12-29

This is the first public release of tracelite, a local trace store for coding agents.

## What is tracelite?

tracelite captures every run of [pi](https://pi.dev) (or anything that speaks OTLP/HTTP JSON),
shows you where runs go wrong, and gives you a review workflow to turn that into fixes. One
Python process, one SQLite file, standard library only.

It's for when you want what Langfuse gives you but can't run Langfuse yet. The data maps onto
the OpenTelemetry GenAI conventions, so when your team does adopt a platform, `tracelite
export-otlp` moves your history into it.

## Key Features

### Trace Capture
- **Live capture** via pi extension: exact tool durations, time to first token, HTTP errors
- **Session import**: backfill from existing pi session files
- **OTLP/HTTP JSON**: receive traces from any OpenTelemetry-compatible source

### Analysis & Insights
- **Overview dashboard**: runs, model calls, tool error rate, cache hit rate, cost
- **Run detail**: timeline, step-by-step I/O, transcript, review form
- **Insights**: 10+ rules that surface likely failures and patterns
- **Review workflow**: mark pass/fail, write notes, add labels, build taxonomy

### Privacy & Security
- Everything stays local: SQLite database on your machine
- Server binds to 127.0.0.1 only (no authentication, don't expose it)
- Three capture policies: `full`, `redacted` (default), `metadata`
- Automatic secret redaction for API keys, tokens, passwords, private keys

## Quick Start

```sh
git clone https://github.com/mxttwoods/tracelite.git && cd tracelite
python3 -m tracelite import-pi        # backfill from ~/.pi/agent/sessions
python3 -m tracelite serve            # http://127.0.0.1:7411
```

Requires Python 3.9+. Nothing to `pip install`.

## Breaking Changes

None (first release).

## Known Limitations

- No authentication; intended for single-user localhost use only
- Protobuf OTLP is not supported (use `OTEL_EXPORTER_OTLP_PROTOCOL=http/json`)
- Costs are list-price calculations; subscription providers show notional values

## Migration Notes

If you're coming from a preview build:
- Database schema is compatible; no migration needed
- Delete `~/.tracelite/traces.db` to start fresh if you prefer

## Acknowledgments

Built with feedback from the pi developer community. Background research and tool comparison
in [docs/RESEARCH.md](../docs/RESEARCH.md).
