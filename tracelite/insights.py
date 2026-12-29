"""Recommendations from trace data.

Each rule reads the database and returns Insight objects: something it noticed, the
evidence (trace ids you can open), and what to try. Rules use plain SQL and simple
thresholds; they point you at traces worth reading, they do not grade the agent.
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Callable

from .review import CORRECTION

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class Insight:
    rule: str
    severity: str  # high | medium | low | info
    title: str
    detail: str
    recommendation: str
    evidence: list[tuple[str, str]] = field(default_factory=list)  # (label, trace_id)


RULES: list[Callable] = []


def rule(fn):
    RULES.append(fn)
    return fn


def run(conn, since_ms: int | None = None) -> list[Insight]:
    _scope(conn, since_ms)
    out: list[Insight] = []
    for fn in RULES:
        out.extend(fn(conn))
    return sorted(out, key=lambda i: SEVERITY_ORDER.get(i.severity, 9))


def _scope(conn, since_ms):
    """Temp views limited to the analysis window, so each rule can ignore the window."""
    since = int(since_ms or 0)
    conn.execute("DROP VIEW IF EXISTS temp.t")
    conn.execute("DROP VIEW IF EXISTS temp.s")
    conn.execute(f"CREATE TEMP VIEW t AS SELECT * FROM trace_stats WHERE COALESCE(started_at, 0) >= {since}")
    conn.execute("CREATE TEMP VIEW s AS SELECT spans.* FROM spans JOIN t ON t.id = spans.trace_id")


def _unique(evidence, n=6):
    """Keep the first evidence item per trace, so one bad run doesn't fill the list."""
    seen, out = set(), []
    for label, trace_id in evidence:
        if trace_id not in seen:
            seen.add(trace_id)
            out.append((label, trace_id))
    return out[:n]


def _pct(a, b):
    return 100.0 * a / b if b else 0.0


def _short(text, n=80):
    text = " ".join((text or "").split())
    return text if len(text) <= n else text[: n - 1] + "…"


def _bash_command(args_json):
    try:
        try:
            parsed = json.loads(args_json or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            parsed = {}
        cmd = parsed.get("command", "") if isinstance(parsed, dict) else ""
    except (ValueError, AttributeError):
        return ""
    return cmd


def _command_key(cmd):
    """Group shell commands by their program and first subcommand: 'npm run test', 'git push'."""
    cmd = re.sub(r"^\s*(cd\s+\S+\s*(&&|;)\s*)+", "", cmd or "")
    tokens = [t for t in re.split(r"\s+", cmd.strip()) if t and "=" not in t[:1]]
    while tokens and re.match(r"^[A-Z_][A-Z0-9_]*=", tokens[0]):
        tokens.pop(0)
    keep = []
    for tok in tokens[:3]:
        if tok.startswith("-") or tok in ("|", "&&", ";", "||") or "/" in tok and keep:
            break
        keep.append(tok)
    return " ".join(keep) or "(empty)"


@rule
def tool_failures(conn):
    rows = conn.execute(
        "SELECT name, COUNT(*) n, SUM(status = 'error') errs FROM s WHERE kind = 'tool' GROUP BY name"
    ).fetchall()
    out = []
    for r in rows:
        if r["n"] >= 10 and r["errs"] >= 5 and _pct(r["errs"], r["n"]) >= 15:
            ex = conn.execute(
                "SELECT trace_id, error FROM s WHERE kind='tool' AND name=? AND status='error' ORDER BY started_at DESC LIMIT 50",
                (r["name"],),
            ).fetchall()
            out.append(Insight(
                "tool_failures", "high" if _pct(r["errs"], r["n"]) >= 30 else "medium",
                f"`{r['name']}` fails {_pct(r['errs'], r['n']):.0f}% of the time ({r['errs']} of {r['n']} calls)",
                "Repeated tool errors cost a turn each and often send the agent down a recovery path.",
                "Open a few of these and look for one cause: wrong arguments, a missing tool permission, "
                "or a tool description that misleads the model. Fix the description or add a rule to AGENTS.md.",
                _unique([(_short(e["error"], 70), e["trace_id"]) for e in ex]),
            ))
    return out


@rule
def failing_commands(conn):
    rows = conn.execute("SELECT trace_id, input, status FROM s WHERE kind='tool' AND name='bash'").fetchall()
    by_key: dict[str, list] = defaultdict(list)
    for r in rows:
        by_key[_command_key(_bash_command(r["input"]))].append(r)
    out = []
    for key, items in by_key.items():
        errs = [i for i in items if i["status"] == "error"]
        traces = {i["trace_id"] for i in errs}
        if len(errs) >= 4 and len(traces) >= 3 and _pct(len(errs), len(items)) >= 25:
            out.append(Insight(
                "failing_commands", "medium",
                f"`{key}` fails in {len(traces)} different runs ({len(errs)}/{len(items)} calls)",
                "The same shell command failing across separate runs usually means the agent does not know how "
                "this project runs it (wrong script name, missing env, wrong directory).",
                f"Write the working form of `{key}` into the project's AGENTS.md, or wrap it in a script.",
                _unique([(_short(_bash_command(e["input"]), 70), e["trace_id"]) for e in reversed(errs)]),
            ))
    return out[:6]


@rule
def repeated_calls(conn):
    rows = conn.execute(
        "SELECT trace_id, name, input, COUNT(*) n FROM s WHERE kind='tool' AND input IS NOT NULL "
        "GROUP BY trace_id, name, input HAVING n >= 3 ORDER BY n DESC LIMIT 200"
    ).fetchall()
    if not rows:
        return []
    traces = Counter(r["trace_id"] for r in rows)
    top = rows[:6]
    return [Insight(
        "repeated_calls", "medium" if len(traces) >= 3 else "low",
        f"Identical tool calls repeated 3+ times in {len(traces)} runs",
        "Calling the same tool with the same arguments again usually means the agent is looping: re-reading "
        "a file it lost from context, or retrying a command hoping for a different result.",
        "Read these runs. If it re-reads files, the context is too small or compaction drops them; if it "
        "retries commands, tell it in AGENTS.md what to do when that command fails.",
        [(f"{r['name']} ×{r['n']}: {_short(r['input'], 50)}", r["trace_id"]) for r in top],
    )]


@rule
def corrections(conn):
    """A prompt like 'no, that's wrong' right after a run is the cheapest failure label you get."""
    rows = conn.execute(
        "SELECT id, session_id, input, started_at FROM t WHERE session_id IS NOT NULL ORDER BY session_id, started_at"
    ).fetchall()
    flagged = [(prev, cur) for prev, cur in zip(rows, rows[1:])
               if prev["session_id"] == cur["session_id"] and CORRECTION.match(cur["input"] or "")]
    if not flagged:
        return []
    return [Insight(
        "corrections", "high" if len(flagged) >= 10 else "medium",
        f"{len(flagged)} runs were followed by a correction from you",
        "When your next message starts with 'no', 'wrong', 'undo' or similar, the run before it probably "
        "went wrong. These are the best traces to review first.",
        "Review these in the queue and write down the first thing that went wrong in each. After 20-30 notes, "
        "group them into failure categories (see Taxonomy).",
        [(f"→ \"{_short(cur['input'], 60)}\"", prev["id"]) for prev, cur in flagged[-8:]],
    )]


@rule
def cache_efficiency(conn):
    rows = conn.execute(
        "SELECT provider, model, COUNT(*) n, SUM(input_tokens) inp, SUM(cache_read) cr, SUM(cost) cost "
        "FROM s WHERE kind='llm' GROUP BY provider, model HAVING n >= 20"
    ).fetchall()
    out = []
    for r in rows:
        total = (r["inp"] or 0) + (r["cr"] or 0)
        if total < 200_000:
            continue
        hit = _pct(r["cr"] or 0, total)
        if hit < 50:
            out.append(Insight(
                "cache_efficiency", "medium" if (r["cost"] or 0) > 1 else "low",
                f"{r['model']}: only {hit:.0f}% of input tokens came from the prompt cache",
                f"{r['n']} calls, {total:,} input tokens. Coding agents resend the whole conversation every turn, "
                "so a healthy cache hit rate is usually 80%+.",
                "Check whether this provider supports prompt caching and whether something changes the start of "
                "the prompt every turn (timestamps, reordered tools, an extension editing the system prompt).",
            ))
    return out


@rule
def expensive_runs(conn):
    total = conn.execute("SELECT COALESCE(SUM(cost),0) FROM t").fetchone()[0]
    if total <= 0:
        return []
    top = conn.execute("SELECT id, input, cost, llm_calls FROM t ORDER BY cost DESC LIMIT 10").fetchall()
    share = _pct(sum(r["cost"] for r in top), total)
    if share < 25:
        return []
    return [Insight(
        "expensive_runs", "info",
        f"Your 10 most expensive runs are {share:.0f}% of all spend (${total:,.2f} list price)",
        "Costs are computed by pi at list price. Subscription providers (e.g. ChatGPT or Claude plans) "
        "show a notional cost you don't actually pay per token.",
        "Look at what these runs have in common: a model choice, a task type, or long loops.",
        [(f"${r['cost']:.2f}, {r['llm_calls']} calls: {_short(r['input'], 50)}", r["id"]) for r in top[:6]],
    )]


@rule
def long_runs(conn):
    rows = conn.execute("SELECT id, input, llm_calls FROM t WHERE llm_calls > 0 ORDER BY llm_calls").fetchall()
    if len(rows) < 20:
        return []
    p90 = rows[int(len(rows) * 0.9)]["llm_calls"]
    limit = max(p90, 40)
    long = [r for r in rows if r["llm_calls"] > limit]
    if not long:
        return []
    return [Insight(
        "long_runs", "low",
        f"{len(long)} runs took more than {limit} model calls",
        f"Half your runs finish within {rows[len(rows) // 2]['llm_calls']} calls. Very long runs are either "
        "big tasks or an agent that lost the thread.",
        "Skim the middle of a few: if the agent repeats itself, break the task up or give it a plan file.",
        [(f"{r['llm_calls']} calls: {_short(r['input'], 50)}", r["id"]) for r in long[-6:]],
    )]


@rule
def context_pressure(conn):
    rows = conn.execute(
        "SELECT trace_id, model, MAX(COALESCE(input_tokens,0) + COALESCE(cache_read,0) + COALESCE(cache_write,0)) ctx "
        "FROM s WHERE kind='llm' GROUP BY trace_id HAVING ctx >= 150000 ORDER BY ctx DESC"
    ).fetchall()
    big = conn.execute(
        "SELECT trace_id, name, COALESCE(json_extract(attrs, '$.output_chars'), LENGTH(output)) len "
        "FROM s WHERE kind='tool' AND len >= 20000 ORDER BY len DESC"
    ).fetchall()
    n_traces = conn.execute("SELECT COUNT(*) FROM t WHERE llm_calls > 0").fetchone()[0]
    out = []
    if len(rows) >= 3:
        out.append(Insight(
            "context_pressure", "medium",
            f"{len(rows)} runs ({_pct(len(rows), n_traces):.0f}%) pushed the context past 150k tokens",
            "Long contexts are slower and cost more per turn, and models get less reliable near their limit.",
            "Compact earlier, start a fresh session per task, or have big outputs written to a file instead of "
            "returned in full.",
            _unique([(f"{r['ctx']:,} tokens ({r['model']})", r["trace_id"]) for r in rows]),
        ))
    tools = Counter(r["name"] for r in big)
    if len(big) >= 10:
        out.append(Insight(
            "large_tool_output", "low",
            f"{len(big)} tool results were over 20k characters (mostly {', '.join(n for n, _ in tools.most_common(3))})",
            "Large tool results fill the context fast and are resent on every later turn.",
            "Tell the agent to use head/tail/grep or offsets for big files and logs, or truncate in the tool.",
            _unique([(f"{r['name']}: {r['len']:,} chars", r["trace_id"]) for r in big]),
        ))
    return out


@rule
def provider_errors(conn):
    rows = conn.execute(
        "SELECT provider, model, error, trace_id FROM s WHERE kind='llm' AND status='error' ORDER BY started_at DESC"
    ).fetchall()
    if not rows:
        return []
    groups = Counter((r["provider"], _short(re.sub(r"\d{3,}", "N", r["error"] or "unknown"), 90)) for r in rows)
    lines = [f"{n}× {prov}: {msg}" for (prov, msg), n in groups.most_common(5)]
    return [Insight(
        "provider_errors", "medium" if len(rows) >= 10 else "low",
        f"{len(rows)} model calls ended in a provider error",
        "Most common: " + " · ".join(lines),
        "Rate limits and 5xx errors are worth a fallback model; 4xx errors (bad model id, unavailable "
        "free tier) are config fixes in models.json.",
        _unique([(_short(r["error"], 70), r["trace_id"]) for r in rows]),
    )]


@rule
def aborted_runs(conn):
    rows = conn.execute("SELECT id, input FROM t WHERE status='aborted' ORDER BY started_at DESC").fetchall()
    if len(rows) < 3:
        return []
    return [Insight(
        "aborted_runs", "medium",
        f"You stopped {len(rows)} runs with Escape",
        "Stopping a run is a strong signal it was heading the wrong way.",
        "Review these in the queue; they are cheap, high-signal failure examples.",
        [(_short(r["input"], 70), r["id"]) for r in rows[:6]],
    )]


@rule
def slow_tools(conn):
    rows = conn.execute(
        "SELECT name, ended_at - started_at d FROM s WHERE kind='tool' AND ended_at IS NOT NULL "
        "AND started_at IS NOT NULL AND json_extract(attrs, '$.approx_timing') IS NULL"
    ).fetchall()
    by: dict[str, list[int]] = defaultdict(list)
    for r in rows:
        by[r["name"]].append(r["d"])
    slow = []
    for name, ds in by.items():
        if len(ds) >= 10:
            ds.sort()
            p95 = ds[int(len(ds) * 0.95)]
            if p95 >= 30_000:
                slow.append((name, p95, len(ds)))
    if not slow:
        return []
    return [Insight(
        "slow_tools", "low",
        "Slow tools: " + ", ".join(f"{n} p95 {p / 1000:.0f}s" for n, p, _ in slow),
        "Measured by the live pi extension (imported sessions don't have exact tool timings).",
        "Long waits often come from test suites or builds; give the agent a faster targeted command.",
    )]


@rule
def review_progress(conn):
    total = conn.execute("SELECT COUNT(*) FROM t").fetchone()[0]
    reviewed = conn.execute("SELECT COUNT(*) FROM t WHERE verdict IS NOT NULL").fetchone()[0]
    if total == 0:
        return []
    if reviewed < 30:
        return [Insight(
            "review_progress", "info",
            f"You've reviewed {reviewed} of {total} runs",
            "Automated rules find symptoms. Reading traces and noting what went wrong is how you find causes.",
            "Open the Review queue and label 30 runs: pass/fail plus one sentence on the first thing that went "
            "wrong. Then group the notes into categories on the Taxonomy page.",
        )]
    return []
