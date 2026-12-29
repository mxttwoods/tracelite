# Changelog

All notable changes to tracelite will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-29

### Added

- Local trace store for coding agent runs (SQLite, standard library only)
- pi extension for live capture with exact tool timings, time to first token, HTTP errors
- Session file importer (`import-pi`) for backfilling from `~/.pi/agent/sessions`
- Web UI with Overview, Runs, Run detail, Review queue, Insights, and Taxonomy pages
- Insights rules: tool failures, failing commands, repeated calls, corrections, cache efficiency,
  expensive/long runs, context pressure, provider errors, aborted runs, slow tools
- Review workflow: pass/fail verdicts, notes, labels, and clustering prompt for taxonomy
- OTLP/HTTP JSON ingest (`POST /v1/traces`) and export (`export-otlp`)
- Native ingest API (`POST /api/ingest`) for the pi extension and custom integrations
- Markdown transcript export (`tracelite show <id>` or `/trace/<id>.md`)
- Three capture policies: `full`, `redacted` (default), `metadata`
- Secret redaction for API keys, tokens, passwords, private keys, URL credentials
- Content truncation with configurable limit (`TRACELITE_MAX_CHARS`)
- Cross-origin POST protection for the local server
- GitHub Actions CI for Python 3.9 and 3.13

### Security

- Server binds to 127.0.0.1 by default; there is no authentication
- Removed test fixture pattern that triggered secret scanners

[0.1.0]: https://github.com/mxttwoods/tracelite/releases/tag/v0.1.0
