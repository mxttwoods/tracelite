"""Backfill from pi session files (~/.pi/agent/sessions/<cwd>/<time>_<id>.jsonl).

One trace per user prompt. Each assistant message is an llm span and each tool result a
tool span under the llm span that asked for it. Session files only carry when an entry
was written, so span start times are approximations: an llm span starts when the entry
before it was written, and a tool span starts when its assistant message was written.

Ids are derived from session and entry ids, so importing the same file twice is a no-op.
Sessions that the live pi extension has already captured are skipped.
"""
from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from . import db

DEFAULT_DIR = Path(os.environ.get("PI_CODING_AGENT_DIR", Path.home() / ".pi" / "agent")) / "sessions"


def _ms(iso: str | None) -> int | None:
    if not iso:
        return None
    return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1000)


def text_of(content: Any) -> str:
    """Join the text blocks of a message content field (a string or a list of blocks)."""
    if isinstance(content, str):
        return content
    parts = []
    for block in content or []:
        if isinstance(block, dict) and block.get("type") == "text":
            parts.append(block.get("text", ""))
        elif isinstance(block, dict) and block.get("type") == "image":
            parts.append("[image]")
    return "\n".join(p for p in parts if p)


def parse_session(path: Path) -> Iterator[dict[str, Any]]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    entries = []
    for line in lines:
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    if not entries or entries[0].get("type") != "session":
        return
    header = entries[0]
    sid = header["id"]
    cwd = header.get("cwd")
    yield {"type": "session", "id": sid, "source": "pi-import", "agent": "pi", "cwd": cwd,
           "started_at": _ms(header.get("timestamp")), "file": str(path), "file_mtime": path.stat().st_mtime}

    trace: dict[str, Any] | None = None
    seq = 0
    prev_ts = _ms(header.get("timestamp"))
    tool_parent: dict[str, tuple[str, str, Any, int | None]] = {}  # toolCallId -> (span id, name, args, start)
    model = None
    last_assistant: dict[str, Any] | None = None

    def close(tr):
        if tr is None:
            return None
        status = "ok"
        if last_assistant is not None:
            stop = last_assistant.get("stopReason")
            status = {"error": "error", "aborted": "aborted"}.get(stop, "ok")
        tr["status"] = status
        tr["ended_at"] = prev_ts
        return tr

    def open_trace(entry_id, ts, prompt):
        return {"type": "trace", "id": f"pi:{sid}:{entry_id}", "session_id": sid, "started_at": ts,
                "input": prompt, "cwd": cwd, "model": model}

    for e in entries[1:]:
        etype = e.get("type")
        ts = _ms(e.get("timestamp")) or prev_ts
        if etype == "session_info" and e.get("name"):
            yield {"type": "session", "id": sid, "name": e["name"]}
        elif etype == "model_change":
            model = e.get("modelId")
        elif etype == "custom_message" and (trace is None or (last_assistant or {}).get("stopReason") == "stop"):
            # An extension message after the agent finished (e.g. a background task
            # notification) starts a new run, so it gets its own trace.
            done = close(trace)
            if done:
                yield done
            prompt = f"[{e.get('customType', 'custom')}] {text_of(e.get('content'))}"
            trace, seq, last_assistant = open_trace(e["id"], ts, prompt), 0, None
            trace["attrs"] = {"trigger": "custom_message"}
            yield dict(trace)
        elif etype == "compaction" and trace is not None:
            seq += 1
            usage = e.get("usage") or {}
            yield {"type": "span", "id": f"pi:{sid}:{e['id']}", "trace_id": trace["id"], "kind": "compaction",
                   "name": "compaction", "seq": seq, "started_at": prev_ts, "ended_at": ts, "status": "ok",
                   "input_tokens": usage.get("input"), "output_tokens": usage.get("output"),
                   "cache_read": usage.get("cacheRead"), "cache_write": usage.get("cacheWrite"),
                   "cost": (usage.get("cost") or {}).get("total"),
                   "attrs": {"tokens_before": e.get("tokensBefore")}}
        elif etype == "message":
            m = e.get("message") or {}
            role = m.get("role")
            if role == "user":
                done = close(trace)
                if done:
                    yield done
                trace, seq, last_assistant = open_trace(e["id"], ts, text_of(m.get("content"))), 0, None
                yield dict(trace)
            elif role == "assistant":
                if trace is None:  # a run started by an extension, with no user prompt
                    trace, seq = open_trace(e["id"], prev_ts, "(no user prompt)"), 0
                    yield dict(trace)
                seq += 1
                span_id = f"pi:{sid}:{e['id']}"
                usage = m.get("usage") or {}
                calls = [c for c in m.get("content") or [] if isinstance(c, dict) and c.get("type") == "toolCall"]
                for c in calls:
                    tool_parent[c.get("id")] = (span_id, c.get("name"), c.get("arguments"), ts)
                stop = m.get("stopReason")
                thinking = sum(len(c.get("thinking", "")) for c in m.get("content") or []
                               if isinstance(c, dict) and c.get("type") == "thinking")
                yield {"type": "span", "id": span_id, "trace_id": trace["id"], "kind": "llm",
                       "name": m.get("model"), "seq": seq, "started_at": prev_ts, "ended_at": ts,
                       "status": {"error": "error", "aborted": "aborted"}.get(stop, "ok"),
                       "error": m.get("errorMessage"), "provider": m.get("provider"), "model": m.get("model"),
                       "input_tokens": usage.get("input"), "output_tokens": usage.get("output"),
                       "cache_read": usage.get("cacheRead"), "cache_write": usage.get("cacheWrite"),
                       "cost": (usage.get("cost") or {}).get("total"), "stop_reason": stop,
                       "output": text_of(m.get("content")),
                       "attrs": {"tool_calls": [c.get("name") for c in calls], "thinking_chars": thinking,
                                 "reasoning_tokens": usage.get("reasoning"), "approx_timing": True}}
                trace["model"] = m.get("model")
                last_assistant = m
                yield {"type": "trace", "id": trace["id"], "model": m.get("model"), "output": text_of(m.get("content")) or None}
            elif role == "toolResult" and trace is not None:
                seq += 1
                parent, name, args, start = tool_parent.get(m.get("toolCallId"), (None, m.get("toolName"), None, prev_ts))
                yield {"type": "span", "id": f"pi:{sid}:{e['id']}", "trace_id": trace["id"], "parent_id": parent,
                       "kind": "tool", "name": m.get("toolName") or name, "seq": seq, "started_at": start,
                       "ended_at": ts, "status": "error" if m.get("isError") else "ok",
                       "error": text_of(m.get("content"))[:2000] if m.get("isError") else None,
                       "input": json.dumps(args) if args is not None else None,
                       "output": text_of(m.get("content")),
                       "attrs": {"tool_call_id": m.get("toolCallId"), "approx_timing": True,
                                 "output_chars": len(text_of(m.get("content")))}}
        prev_ts = ts
    done = close(trace)
    if done:
        yield done


def import_dir(conn, root: Path = DEFAULT_DIR, force: bool = False, log=print) -> dict[str, int]:
    stats = {"files": 0, "imported": 0, "unchanged": 0, "live": 0, "records": 0}
    for path in sorted(Path(root).glob("*/*.jsonl")):
        stats["files"] += 1
        sid = path.stem.split("_", 1)[-1]
        row = conn.execute("SELECT source, file_mtime FROM sessions WHERE id = ?", (sid,)).fetchone()
        if row and row["source"] == "pi-plugin":
            stats["live"] += 1
            continue
        if row and not force and row["file_mtime"] == path.stat().st_mtime:
            stats["unchanged"] += 1
            continue
        try:
            stats["records"] += db.ingest(conn, parse_session(path))
            stats["imported"] += 1
        except Exception as exc:  # one bad file should not stop a backfill
            log(f"skipped {path}: {exc}")
    return stats
