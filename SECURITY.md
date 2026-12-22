# Security

There is no authentication. The server is meant to bind to localhost only: `tracelite serve` listens on 127.0.0.1 unless you pass `--host`. Do not expose that port to a network.

Traces can include prompts and tool output. Keep the database (`~/.tracelite/traces.db`) on your machine.

Report security issues and other bugs by opening a GitHub issue: <https://github.com/mxttwoods/tracelite/issues/new>.
