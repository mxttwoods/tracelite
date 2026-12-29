"""SQLite storage. Every write goes through ingest(), which applies the capture policy.

Records are plain dicts with a "type" of session, trace, span or annotation. Sessions,
traces and spans are upserted by id, and a later record only fills in fields it carries,
so a trace can be opened by one record and closed by another, and re-importing the same
data changes nothing.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable

from . import redact

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
  id          TEXT PRIMARY KEY,
  source      TEXT,                   -- pi-plugin | pi-import | otlp
  agent       TEXT,                   -- pi, claude-code, ...
  cwd         TEXT,
  name        TEXT,
  started_at  INTEGER,                -- unix ms
  file        TEXT,                   -- session file a pi-import came from
  file_mtime  REAL
);
CREATE TABLE IF NOT EXISTS traces (
  id          TEXT PRIMARY KEY,       -- one trace = one user prompt and everything it caused
  session_id  TEXT,
  started_at  INTEGER,
  ended_at    INTEGER,
  input       TEXT,                   -- the prompt
  output      TEXT,                   -- final assistant text
  status      TEXT,                   -- ok | error | aborted | running
  model       TEXT,
  cwd         TEXT,
  attrs       TEXT                    -- JSON
);
CREATE TABLE IF NOT EXISTS spans (
  id            TEXT PRIMARY KEY,
  trace_id      TEXT NOT NULL,
  parent_id     TEXT,
  kind          TEXT NOT NULL,        -- llm | tool | compaction
  name          TEXT,
  seq           INTEGER,              -- order within the trace
  started_at    INTEGER,
  ended_at      INTEGER,
  status        TEXT,                 -- ok | error | aborted
  error         TEXT,
  provider      TEXT,
  model         TEXT,
  input_tokens  INTEGER,              -- uncached input, pi convention
  output_tokens INTEGER,
  cache_read    INTEGER,
  cache_write   INTEGER,
  cost          REAL,
  ttft_ms       INTEGER,
  stop_reason   TEXT,
  input         TEXT,                 -- tool arguments (JSON) for tools
  output        TEXT,                 -- assistant text or tool result
  attrs         TEXT                  -- JSON
);
CREATE TABLE IF NOT EXISTS annotations (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  trace_id    TEXT NOT NULL,
  verdict     TEXT,                   -- pass | fail | NULL
  note        TEXT,                   -- open coding: what went wrong first
  labels      TEXT,                   -- JSON list, axial coding: failure categories
  source      TEXT,                   -- ui | pi | api
  created_at  INTEGER
);
"""

INDEXES_AND_VIEW = """
CREATE INDEX IF NOT EXISTS spans_trace ON spans(trace_id, seq);
CREATE INDEX IF NOT EXISTS traces_session ON traces(session_id, started_at);
CREATE INDEX IF NOT EXISTS traces_started ON traces(started_at);
CREATE INDEX IF NOT EXISTS annotations_trace ON annotations(trace_id, id);

-- Per-trace rollup used by every page.
DROP VIEW IF EXISTS trace_stats;
CREATE VIEW trace_stats AS
SELECT t.*,
  (SELECT COUNT(*) FROM spans s WHERE s.trace_id = t.id AND s.kind = 'llm')  AS llm_calls,
  (SELECT COUNT(*) FROM spans s WHERE s.trace_id = t.id AND s.kind = 'tool') AS tool_calls,
  (SELECT COUNT(*) FROM spans s WHERE s.trace_id = t.id AND s.kind = 'tool' AND s.status = 'error') AS tool_errors,
  (SELECT COALESCE(SUM(input_tokens),0) FROM spans s WHERE s.trace_id = t.id) AS input_tokens,
  (SELECT COALESCE(SUM(output_tokens),0) FROM spans s WHERE s.trace_id = t.id) AS output_tokens,
  (SELECT COALESCE(SUM(cache_read),0) FROM spans s WHERE s.trace_id = t.id) AS cache_read,
  (SELECT COALESCE(SUM(cache_write),0) FROM spans s WHERE s.trace_id = t.id) AS cache_write,
  (SELECT COALESCE(SUM(cost),0) FROM spans s WHERE s.trace_id = t.id) AS cost,
  (SELECT verdict FROM annotations a WHERE a.trace_id = t.id ORDER BY a.id DESC LIMIT 1) AS verdict
FROM traces t;
"""

COLUMNS = {
    "sessions": ["id", "source", "agent", "cwd", "name", "started_at", "file", "file_mtime"],
    "traces": ["id", "session_id", "started_at", "ended_at", "input", "output", "status", "model", "cwd", "attrs"],
    "spans": [
        "id", "trace_id", "parent_id", "kind", "name", "seq", "started_at", "ended_at", "status", "error",
        "provider", "model", "input_tokens", "output_tokens", "cache_read", "cache_write", "cost", "ttft_ms",
        "stop_reason", "input", "output", "attrs",
    ],
}
INT_FIELDS = {
    "sessions": ("started_at",),
    "traces": ("started_at", "ended_at"),
    "spans": ("seq", "started_at", "ended_at", "input_tokens", "output_tokens", "cache_read",
              "cache_write", "ttft_ms"),
}
SQLITE_INT_MIN = -(2 ** 63)
SQLITE_INT_MAX = 2 ** 63 - 1
TERMINAL_STATUS = frozenset({"ok", "error", "aborted"})
# Fields that hold prompt, response or tool content. The capture policy applies to these.
CONTENT_FIELDS = {"traces": ("input", "output"), "spans": ("input", "output", "error")}
# Other stored strings that can still carry secrets into the UI and exports.
SECRET_FIELDS = {
    "sessions": ("cwd", "name"),
    "traces": ("cwd", "model"),
    "spans": ("name", "model", "provider"),
}


def default_path() -> Path:
    return Path(os.environ.get("TRACELITE_DB", Path.home() / ".tracelite" / "traces.db"))


def connect(path: Path | str | None = None, init: bool = True) -> sqlite3.Connection:
    path = Path(path) if path else default_path()
    if str(path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    if init:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
        _migrate(conn)
        conn.executescript(INDEXES_AND_VIEW)
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    """Add columns that older or partial databases are missing so the view can be created."""
    for table, cols in COLUMNS.items():
        existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        if not existing:
            continue
        for col in cols:
            if col not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col}")
    annotation_cols = {row[1] for row in conn.execute("PRAGMA table_info(annotations)")}
    if annotation_cols:
        for col in ("trace_id", "verdict", "note", "labels", "source", "created_at"):
            if col not in annotation_cols:
                conn.execute(f"ALTER TABLE annotations ADD COLUMN {col}")


def _upsert(conn: sqlite3.Connection, table: str, rec: dict[str, Any]) -> None:
    cols = [c for c in COLUMNS[table] if c in rec]
    if "id" not in cols:
        raise ValueError(f"{table} record needs an id")
    values = [json.dumps(rec[c]) if c == "attrs" and not isinstance(rec[c], (str, type(None))) else rec[c] for c in cols]
    updates = ", ".join(f"{c} = COALESCE(excluded.{c}, {table}.{c})" for c in cols if c != "id")
    sql = f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})"
    sql += f" ON CONFLICT(id) DO UPDATE SET {updates}" if updates else " ON CONFLICT(id) DO NOTHING"
    conn.execute(sql, values)


def _require_sqlite_int(name: str, value: Any) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if value < SQLITE_INT_MIN or value > SQLITE_INT_MAX:
        raise ValueError(f"{name} is out of range")


def _normalize_attrs(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValueError("attrs must be JSON") from exc
        if not isinstance(parsed, (dict, list)):
            raise ValueError("attrs must be a JSON object or array")
        return value
    raise ValueError("attrs must be a JSON object or array")


def ingest(conn: sqlite3.Connection, records: Iterable[dict[str, Any]], policy: redact.Policy | None = None) -> int:
    """Write records in one transaction. Returns the number written."""
    if isinstance(records, (str, bytes, dict)) or records is None:
        raise ValueError("records must be a list of objects")
    policy = policy or redact.Policy.from_env()
    n = 0
    with conn:
        for rec in records:
            if not isinstance(rec, dict):
                raise ValueError("each record must be an object")
            kind = rec.get("type")
            if kind == "annotation":
                add_annotation(conn, rec["trace_id"], rec.get("verdict"), rec.get("note"), rec.get("labels"),
                               rec.get("source", "api"), commit=False, policy=policy)
            elif kind in ("session", "trace", "span"):
                table = kind + "s"
                rec = dict(rec)
                for field in INT_FIELDS.get(table, ()):
                    if field in rec:
                        _require_sqlite_int(field, rec[field])
                if "cost" in rec and rec["cost"] is not None and not isinstance(rec["cost"], (int, float)):
                    raise ValueError("cost must be a number")
                if rec.get("attrs") is not None:
                    rec["attrs"] = _normalize_attrs(rec["attrs"])
                if kind == "session" and rec.get("source") == "pi-plugin":
                    _hand_session_to_plugin(conn, rec)
                for field in CONTENT_FIELDS.get(table, ()):
                    if rec.get(field) is not None:
                        rec[field] = policy.apply(rec[field], field)
                for field in SECRET_FIELDS.get(table, ()):
                    if rec.get(field) is not None:
                        rec[field] = _redact_text(rec[field], policy)
                if rec.get("attrs") is not None:
                    rec["attrs"] = _redact_attrs(rec["attrs"], policy)
                if kind == "trace":
                    _keep_terminal_status(conn, rec)
                _upsert(conn, table, rec)
            else:
                continue
            n += 1
    return n


def _keep_terminal_status(conn: sqlite3.Connection, rec: dict[str, Any]) -> None:
    """A late open record must not turn a finished run back into running."""
    if rec.get("status") != "running" or "id" not in rec:
        return
    row = conn.execute("SELECT status FROM traces WHERE id = ?", (rec["id"],)).fetchone()
    if row and row["status"] in TERMINAL_STATUS:
        rec["status"] = row["status"]


def _redact_text(value, policy: redact.Policy):
    if value is None or policy.mode == "full":
        return value
    return redact.redact_secrets(value if isinstance(value, str) else str(value))


def _redact_attrs(value, policy: redact.Policy):
    """Redact the serialized attrs so JSON keys like "token" are visible to the assignment rule."""
    if value is None or policy.mode == "full":
        return value
    if not isinstance(value, str):
        value = json.dumps(value)
    return redact.redact_secrets(value)


def _hand_session_to_plugin(conn, rec) -> None:
    """The live extension took over a session the importer had been reading (a resumed
    session, or the watcher got there first). Drop imported runs from the point the
    extension started, so the same run isn't stored twice."""
    row = conn.execute("SELECT source FROM sessions WHERE id = ?", (rec["id"],)).fetchone()
    if row is None or row["source"] != "pi-import" or not rec.get("started_at"):
        return
    ids = [r[0] for r in conn.execute(
        "SELECT id FROM traces WHERE session_id = ? AND started_at >= ? AND id LIKE 'pi:%'",
        (rec["id"], rec["started_at"] - 5000))]
    for tid in ids:
        conn.execute("DELETE FROM spans WHERE trace_id = ?", (tid,))
        conn.execute("DELETE FROM traces WHERE id = ?", (tid,))


def add_annotation(conn, trace_id, verdict=None, note=None, labels=None, source="ui", commit=True,
                   policy: redact.Policy | None = None) -> None:
    if verdict not in (None, "pass", "fail"):
        raise ValueError("verdict must be pass, fail or empty")
    policy = policy or redact.Policy.from_env()
    note = (note or "").strip() or None
    if note is not None:
        # Notes are review content: apply the same capture policy as prompts and tool output.
        note = policy.apply(note, "note")
        if note is not None:
            note = note.strip() or None
    if isinstance(labels, str):
        labels = [labels]
    elif labels is not None and not isinstance(labels, (list, tuple)):
        raise ValueError("labels must be a list or a string")
    cleaned = []
    for label in labels or []:
        if not label or not str(label).strip():
            continue
        text = str(label).strip()
        if policy.mode != "full":
            text = redact.redact_secrets(text)
        cleaned.append(text.lower().replace(" ", "-"))
    clean = sorted(set(cleaned))
    conn.execute(
        "INSERT INTO annotations (trace_id, verdict, note, labels, source, created_at) VALUES (?,?,?,?,?,?)",
        (trace_id, verdict, note, json.dumps(clean), source, int(time.time() * 1000)),
    )
    if commit:
        conn.commit()


def latest_annotation(conn, trace_id):
    return conn.execute("SELECT * FROM annotations WHERE trace_id = ? ORDER BY id DESC LIMIT 1", (trace_id,)).fetchone()
