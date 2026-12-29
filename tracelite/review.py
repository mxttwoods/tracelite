"""Error analysis helpers: the review queue, the failure taxonomy, and transcripts.

The workflow follows Hamel Husain and Shreya Shankar's error analysis method:
1. Read traces and write one note per trace on the first thing that went wrong (open coding).
2. Group the notes into failure categories and count them (axial coding).
3. Fix the biggest category, then repeat.

The queue mixes likely failures (aborted, errors, corrections, loops) with random runs,
so you also see what "normal" looks like and find failures no rule knows about.
"""
from __future__ import annotations

import json
import random
import re
from datetime import datetime

CORRECTION = re.compile(
    r"^\s*(no\b|nope|wrong|stop\b|don'?t\b|do not\b|that'?s not|that is not|why did you|you (didn'?t|did not|"
    r"forgot|broke|missed)|undo|revert|actually\b|wait\b|that didn'?t work|still (broken|failing|not))",
    re.I,
)


def corrected_trace_ids(conn) -> dict[str, str]:
    """Trace id -> the correcting prompt that followed it in the same session."""
    rows = conn.execute(
        "SELECT id, session_id, input FROM traces WHERE session_id IS NOT NULL ORDER BY session_id, started_at"
    ).fetchall()
    out = {}
    for prev, cur in zip(rows, rows[1:]):
        if prev["session_id"] == cur["session_id"] and CORRECTION.match(cur["input"] or ""):
            out[prev["id"]] = cur["input"]
    return out


def queue(conn, limit: int = 50, seed: int | None = None) -> list[dict]:
    """Unreviewed traces, most suspicious first, with every fourth slot a random pick."""
    corrected = corrected_trace_ids(conn)
    loops = {r[0] for r in conn.execute(
        "SELECT DISTINCT trace_id FROM spans WHERE kind='tool' AND input IS NOT NULL "
        "GROUP BY trace_id, name, input HAVING COUNT(*) >= 3")}
    rows = conn.execute(
        "SELECT * FROM trace_stats WHERE verdict IS NULL AND id NOT IN (SELECT trace_id FROM annotations) "
        "AND llm_calls > 0 ORDER BY started_at DESC LIMIT 5000"
    ).fetchall()
    scored = []
    for r in rows:
        reasons = []
        if r["status"] == "aborted":
            reasons.append("you stopped it")
        if r["status"] == "error":
            reasons.append("ended in an error")
        if r["id"] in corrected:
            reasons.append("you corrected it next")
        if r["id"] in loops:
            reasons.append("repeated tool calls")
        if r["tool_errors"] >= 3:
            reasons.append(f"{r['tool_errors']} tool errors")
        if r["llm_calls"] >= 40:
            reasons.append(f"{r['llm_calls']} model calls")
        score = len(reasons) * 10 + min(r["tool_errors"], 5)
        scored.append((score, r, reasons))
    suspicious = [x for x in sorted(scored, key=lambda x: (-x[0], -(x[1]["started_at"] or 0))) if x[0] > 0]
    rest = [x for x in scored if x[0] == 0]
    random.Random(seed).shuffle(rest)
    out, si, ri = [], 0, 0
    while len(out) < limit and (si < len(suspicious) or ri < len(rest)):
        take_random = (len(out) % 4 == 3 and ri < len(rest)) or si >= len(suspicious)
        if take_random:
            _, r, _ = rest[ri]
            ri += 1
            out.append({"trace": r, "reasons": ["random sample"]})
        else:
            _, r, reasons = suspicious[si]
            si += 1
            out.append({"trace": r, "reasons": reasons})
    return out


def taxonomy(conn) -> dict:
    """Latest annotation per trace, grouped by label."""
    rows = conn.execute(
        "SELECT a.*, t.input FROM annotations a JOIN traces t ON t.id = a.trace_id "
        "WHERE a.id IN (SELECT MAX(id) FROM annotations GROUP BY trace_id) ORDER BY a.id DESC"
    ).fetchall()
    labels: dict[str, list] = {}
    unlabeled_fails = []
    counts = {"pass": 0, "fail": 0, "none": 0}
    for r in rows:
        counts[r["verdict"] or "none"] += 1
        ls = json.loads(r["labels"] or "[]")
        for label in ls:
            labels.setdefault(label, []).append(r)
        if r["verdict"] == "fail" and not ls:
            unlabeled_fails.append(r)
    ordered = sorted(labels.items(), key=lambda kv: -len(kv[1]))
    return {"counts": counts, "labels": ordered, "unlabeled_fails": unlabeled_fails, "reviewed": len(rows)}


def all_labels(conn) -> list[str]:
    seen: dict[str, int] = {}
    for (raw,) in conn.execute("SELECT labels FROM annotations"):
        for label in json.loads(raw or "[]"):
            seen[label] = seen.get(label, 0) + 1
    return sorted(seen, key=lambda k: -seen[k])


def clustering_prompt(conn) -> str:
    """A prompt you can hand to any model to propose failure categories from your notes."""
    rows = conn.execute(
        "SELECT a.trace_id, a.note, a.labels FROM annotations a "
        "WHERE a.id IN (SELECT MAX(id) FROM annotations GROUP BY trace_id) AND a.verdict = 'fail' AND a.note IS NOT NULL"
    ).fetchall()
    notes = "\n".join(f"- [{r['trace_id']}] {r['note']}" + (f"  (labels: {', '.join(json.loads(r['labels']))})"
                                                             if json.loads(r["labels"] or "[]") else "") for r in rows)
    return (
        "Below are my notes on coding-agent runs that went wrong. Each note describes the first thing that "
        "went wrong in one run.\n\n"
        "Group them into 4-8 failure categories. For each category give a short kebab-case label, a one-line "
        "definition someone else could apply, and the trace ids that belong to it. Every note goes in exactly "
        "one category. Don't invent categories that no note supports. Then list which category to fix first and "
        "a concrete change (to AGENTS.md, a skill, a tool, or the model choice) that would prevent it.\n\n"
        f"Notes ({len(rows)}):\n{notes}\n"
    )


def _fmt_ts(ms):
    if not ms:
        return "?"
    try:
        return datetime.fromtimestamp(int(ms) / 1000).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OSError, OverflowError):
        return str(ms)


def transcript(conn, trace_id: str, max_chars: int = 3000) -> str:
    """The run as Markdown, to paste into an agent and ask what went wrong."""
    t = conn.execute("SELECT * FROM trace_stats WHERE id = ?", (trace_id,)).fetchone()
    if t is None:
        raise KeyError(trace_id)

    def cut(s):
        s = s or ""
        return s if len(s) <= max_chars else s[:max_chars] + f"\n…[{len(s) - max_chars} more chars]"

    lines = [f"# Agent run {trace_id}", "",
             f"- started: {_fmt_ts(t['started_at'])}  status: {t['status']}  model: {t['model']}",
             f"- cwd: {t['cwd']}", f"- {t['llm_calls']} model calls, {t['tool_calls']} tool calls "
             f"({t['tool_errors']} failed), ${t['cost'] or 0:.4f}", "", "## User prompt", "", cut(t["input"]), ""]
    for s in conn.execute("SELECT * FROM spans WHERE trace_id = ? ORDER BY seq, started_at", (trace_id,)):
        if s["kind"] == "llm":
            try:
                attrs = json.loads(s["attrs"] or "{}")
            except (TypeError, ValueError, json.JSONDecodeError):
                attrs = {}
            calls = attrs.get("tool_calls") or [] if isinstance(attrs, dict) else []
            lines += [f"## Assistant ({s['model']}, stop: {s['stop_reason']})", ""]
            if s["output"]:
                lines += [cut(s["output"]), ""]
            if s["error"]:
                lines += [f"**Error:** {cut(s['error'])}", ""]
            if calls:
                lines += [f"_calls: {', '.join(calls)}_", ""]
        elif s["kind"] == "tool":
            flag = " — ERROR" if s["status"] == "error" else ""
            lines += [f"### Tool `{s['name']}`{flag}", "", "```json", cut(s["input"]), "```", "",
                      "```", cut(s["output"]), "```", ""]
        else:
            lines += [f"## [{s['kind']}]", ""]
    a = conn.execute("SELECT * FROM annotations WHERE trace_id = ? ORDER BY id DESC LIMIT 1", (trace_id,)).fetchone()
    if a:
        lines += ["## My review", "", f"verdict: {a['verdict']}  labels: {', '.join(json.loads(a['labels'] or '[]'))}",
                  "", a["note"] or "", ""]
    return "\n".join(lines)
