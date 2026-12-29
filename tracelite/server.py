"""HTTP server: ingest endpoints plus a server-rendered UI. Standard library only.

Binds to 127.0.0.1 by default. There is no authentication, so don't expose it.
State-changing requests from another origin are rejected.
"""
from __future__ import annotations

import html
import json
import threading
import time
import traceback
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

from . import db, insights, otlp, pi_import, review

DAY = 86_400_000


def esc(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def fmt_ts(ms, with_date=True):
    if not ms:
        return ""
    try:
        ms = int(ms)
        return datetime.fromtimestamp(ms / 1000).strftime("%Y-%m-%d %H:%M" if with_date else "%H:%M:%S")
    except (TypeError, ValueError, OSError, OverflowError):
        return str(ms)


def load_attrs(raw):
    if not raw:
        return {}
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw)
    except (TypeError, ValueError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def query_int(qs, name, default):
    raw = (qs.get(name) or [str(default)])[0]
    if raw in ("", None):
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if value < db.SQLITE_INT_MIN or value > db.SQLITE_INT_MAX:
        raise ValueError(f"{name} is out of range")
    return value


def fmt_dur(ms):
    if ms is None:
        return ""
    if ms < 1000:
        return f"{ms}ms"
    if ms < 60_000:
        return f"{ms / 1000:.1f}s"
    return f"{ms // 60_000}m{(ms % 60_000) // 1000:02d}s"


def fmt_tokens(n):
    n = n or 0
    return f"{n / 1e6:.1f}M" if n >= 1e6 else f"{n / 1e3:.1f}k" if n >= 1e3 else str(n)


def short(text, n=90):
    text = " ".join((text or "").split())
    return text if len(text) <= n else text[: n - 1] + "…"


def pill(status):
    return f'<span class="pill {esc(status)}">{esc(status or "—")}</span>'


def verdict_pill(v):
    return f'<span class="pill v-{esc(v)}">{esc(v)}</span>' if v else '<span class="muted">—</span>'


def trace_link(tid, label=None):
    return f'<a href="/trace/{quote(tid, safe="")}">{esc(label if label is not None else tid)}</a>'


CSS = """
:root { --bg:#fbfbfa; --fg:#1d1d1b; --muted:#6b6b66; --line:#e4e3df; --card:#fff; --accent:#2f5fd0;
  --ok:#1f7a4d; --err:#b42318; --warn:#a15c00; --bar:#9db4ea; --bar2:#e8b04a; }
@media (prefers-color-scheme: dark) { :root { --bg:#141413; --fg:#e8e6e1; --muted:#9a988f; --line:#2c2b28;
  --card:#1c1c1a; --accent:#8fb0ff; --ok:#5cc28f; --err:#ff8070; --warn:#e8b04a; --bar:#3e5a9e; --bar2:#a8782a; } }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--fg); font:14px/1.45 -apple-system, BlinkMacSystemFont,
  "Segoe UI", Inter, sans-serif; }
a { color:var(--accent); text-decoration:none; } a:hover { text-decoration:underline; }
header { display:flex; gap:22px; align-items:center; padding:10px 24px; border-bottom:1px solid var(--line);
  background:var(--card); position:sticky; top:0; z-index:2; }
header .brand { font-weight:650; letter-spacing:-.01em; color:var(--fg); }
header nav a { color:var(--muted); margin-right:16px; } header nav a.on { color:var(--fg); font-weight:600; }
main { max-width:1180px; margin:0 auto; padding:20px 24px 60px; }
h1 { font-size:20px; margin:4px 0 14px; letter-spacing:-.01em; } h2 { font-size:15px; margin:26px 0 10px; }
.muted { color:var(--muted); } .mono, code, pre { font-family:ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size:12.5px; }
.tiles { display:grid; grid-template-columns:repeat(auto-fill, minmax(150px, 1fr)); gap:10px; }
.tile { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:10px 12px; }
.tile .k { color:var(--muted); font-size:12px; } .tile .v { font-size:20px; font-weight:600;
  font-variant-numeric:tabular-nums; }
table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line);
  border-radius:8px; overflow:hidden; }
th, td { text-align:left; padding:7px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
th { font-weight:600; font-size:12px; color:var(--muted); background:var(--bg); }
td.num, th.num { text-align:right; font-variant-numeric:tabular-nums; white-space:nowrap; }
tr:last-child td { border-bottom:none; }
.pill { display:inline-block; padding:0 7px; border-radius:10px; font-size:12px; border:1px solid var(--line); }
.pill.ok, .pill.v-pass { color:var(--ok); } .pill.error, .pill.v-fail { color:var(--err); }
.pill.aborted, .pill.running { color:var(--warn); }
.card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px 14px;
  margin-bottom:10px; }
.insight .sev { font-size:11px; text-transform:uppercase; letter-spacing:.05em; font-weight:700; }
.sev.high { color:var(--err); } .sev.medium { color:var(--warn); } .sev.low, .sev.info { color:var(--muted); }
.insight h3 { margin:2px 0 6px; font-size:14.5px; } .insight p { margin:4px 0; }
.insight ul { margin:6px 0 0; padding-left:18px; }
form.filters { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px; }
input, select, textarea, button { font:inherit; color:var(--fg); background:var(--card); border:1px solid var(--line);
  border-radius:6px; padding:5px 8px; }
button { cursor:pointer; } button.primary { background:var(--accent); color:#fff; border-color:var(--accent); }
textarea { width:100%; }
.grid2 { display:grid; grid-template-columns:minmax(0, 1fr) 320px; gap:18px; align-items:start; }
@media (max-width: 900px) { .grid2 { grid-template-columns:1fr; } }
.wf { background:var(--card); border:1px solid var(--line); border-radius:8px; }
.wf .row { display:grid; grid-template-columns:270px minmax(0,1fr) 70px; gap:8px; padding:3px 10px;
  border-bottom:1px solid var(--line); align-items:center; font-size:12.5px; }
.wf .row:last-child { border-bottom:none; }
.wf .name { white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.wf .lane { position:relative; height:12px; }
.wf .bar { position:absolute; top:1px; height:10px; border-radius:2px; background:var(--bar); min-width:2px; }
.wf .bar.tool { background:var(--bar2); } .wf .bar.error { background:var(--err); }
.wf .indent { padding-left:18px; }
details.span { background:var(--card); border:1px solid var(--line); border-radius:8px; margin:6px 0; }
details.span summary { cursor:pointer; padding:6px 10px; list-style:none; display:flex; gap:10px;
  align-items:baseline; }
details.span summary::-webkit-details-marker { display:none; }
details.span .body { padding:0 10px 10px; }
details.span.tool { margin-left:26px; }
pre { white-space:pre-wrap; word-break:break-word; background:var(--bg); border:1px solid var(--line);
  border-radius:6px; padding:8px; max-height:420px; overflow:auto; margin:6px 0; }
.prompt { white-space:pre-wrap; background:var(--card); border:1px solid var(--line); border-radius:8px;
  padding:10px 12px; max-height:260px; overflow:auto; }
.labels span { display:inline-block; border:1px solid var(--line); border-radius:10px; padding:0 8px;
  margin:2px 4px 2px 0; font-size:12px; cursor:pointer; }
.chart { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:10px; }
.chart svg { width:100%; height:120px; display:block; }
.chart rect.r { fill:var(--bar); } .chart rect.e { fill:var(--err); }
.legend { font-size:12px; color:var(--muted); }
.legend i { display:inline-block; width:9px; height:9px; border-radius:2px; margin:0 4px 0 10px; }
.reasons { color:var(--warn); font-size:12px; }
.flash { background:var(--card); border:1px solid var(--ok); color:var(--ok); padding:6px 10px; border-radius:6px;
  margin-bottom:12px; }
"""

NAV = [("/", "Overview"), ("/traces", "Runs"), ("/review", "Review"), ("/insights", "Insights"),
       ("/taxonomy", "Taxonomy")]


def page(title, body, active="/"):
    nav = "".join(f'<a href="{h}" class="{"on" if h == active else ""}">{n}</a>' for h, n in NAV)
    return (f'<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width, initial-scale=1"><title>{esc(title)} · tracelite</title>'
            f'<style>{CSS}</style></head><body><header><a class="brand" href="/">tracelite</a><nav>{nav}</nav>'
            f'</header><main>{body}</main></body></html>')


def window(qs):
    days = query_int(qs, "days", 30)
    if days < 0:
        raise ValueError("days must be an integer")
    since = int(time.time() * 1000) - days * DAY if days > 0 else 0
    if since < db.SQLITE_INT_MIN or since > db.SQLITE_INT_MAX:
        raise ValueError("days is out of range")
    return days, since


def window_links(days, base):
    opts = [(1, "24h"), (7, "7d"), (30, "30d"), (0, "all")]
    return " · ".join(f'<b>{l}</b>' if d == days else f'<a href="{base}?days={d}">{l}</a>' for d, l in opts)


# --- pages ------------------------------------------------------------------------------

def overview(conn, qs):
    days, since = window(qs)
    q = "FROM trace_stats WHERE COALESCE(started_at,0) >= ?"
    k = conn.execute(f"SELECT COUNT(*) runs, COUNT(DISTINCT session_id) sessions, SUM(llm_calls) llm, "
                     f"SUM(tool_calls) tools, SUM(tool_errors) terr, SUM(cost) cost, SUM(input_tokens) inp, "
                     f"SUM(cache_read) cr, SUM(output_tokens) outp, SUM(status='error') errs, "
                     f"SUM(status='aborted') aborted, SUM(verdict IS NOT NULL) reviewed, SUM(verdict='fail') fails "
                     f"{q}", (since,)).fetchone()
    runs = k["runs"] or 0
    if runs == 0:
        return page("Overview", '<h1>No runs yet</h1><p>Start capturing with the pi extension, or backfill '
                    'your existing pi sessions:</p><pre>tracelite import-pi</pre>'
                    f'<p class="muted">Window: {window_links(days, "/")}</p>')
    cache_hit = 100 * (k["cr"] or 0) / max(1, (k["inp"] or 0) + (k["cr"] or 0))
    tiles = [("Runs", f"{runs:,}"), ("Sessions", f"{k['sessions']:,}"), ("Model calls", f"{k['llm'] or 0:,}"),
             ("Tool calls", f"{k['tools'] or 0:,}"),
             ("Tool error rate", f"{100 * (k['terr'] or 0) / max(1, k['tools'] or 0):.1f}%"),
             ("Runs errored / stopped", f"{k['errs'] or 0} / {k['aborted'] or 0}"),
             ("Cache hit", f"{cache_hit:.0f}%"), ("Tokens in / out", f"{fmt_tokens((k['inp'] or 0) + (k['cr'] or 0))} / "
                                                                  f"{fmt_tokens(k['outp'])}"),
             ("List-price cost", f"${k['cost'] or 0:,.2f}"),
             ("Reviewed (fail)", f"{k['reviewed'] or 0} ({k['fails'] or 0})")]
    out = [f'<h1>Overview <span class="muted" style="font-size:13px;font-weight:400">{window_links(days, "/")}'
           f'</span></h1><div class="tiles">']
    out += [f'<div class="tile"><div class="k">{esc(a)}</div><div class="v">{esc(b)}</div></div>' for a, b in tiles]
    out.append("</div>")
    out.append(daily_chart(conn, since if since else None))
    top = insights.run(conn, since)[:3]
    if top:
        out.append('<h2>Top insights <a class="muted" style="font-weight:400" href="/insights?days='
                   f'{days}">all →</a></h2>')
        out += [insight_card(i) for i in top]
    out.append("<h2>Models</h2>")
    out.append(models_table(conn, since))
    recent = conn.execute(f"SELECT * {q} ORDER BY started_at DESC LIMIT 12", (since,)).fetchall()
    out.append('<h2>Recent runs <a class="muted" style="font-weight:400" href="/traces">all →</a></h2>')
    out.append(runs_table(recent))
    return page("Overview", "".join(out), "/")


def daily_chart(conn, since):
    since = since or conn.execute("SELECT MIN(started_at) FROM traces").fetchone()[0] or 0
    rows = conn.execute(
        "SELECT date(started_at/1000, 'unixepoch', 'localtime') d, COUNT(*) n, SUM(status != 'ok') bad "
        "FROM traces WHERE started_at >= ? GROUP BY d ORDER BY d", (since,)).fetchall()
    if len(rows) < 2:
        return ""
    # Fill in days with no runs so the x axis is real time.
    from datetime import date, timedelta
    rows = [r for r in rows if r["d"]]
    if len(rows) < 2:
        return ""
    have = {r["d"]: r for r in rows}
    try:
        day, last = date.fromisoformat(rows[0]["d"]), date.fromisoformat(rows[-1]["d"])
    except ValueError:
        return ""
    rows = []
    while day <= last:
        rows.append(have.get(day.isoformat(), {"d": day.isoformat(), "n": 0, "bad": 0}))
        day += timedelta(days=1)
    w, h = 1000, 110
    bw = w / len(rows)
    mx = max(r["n"] for r in rows)
    bars = []
    for i, r in enumerate(rows):
        bh = h * r["n"] / mx
        eh = h * (r["bad"] or 0) / mx
        x = i * bw + 1
        bars.append(f'<rect class="r" x="{x:.1f}" y="{h - bh:.1f}" width="{max(bw - 2, 1):.1f}" height="{bh:.1f}">'
                    f'<title>{r["d"]}: {r["n"]} runs, {r["bad"]} errored/stopped</title></rect>')
        if eh:
            bars.append(f'<rect class="e" x="{x:.1f}" y="{h - eh:.1f}" width="{max(bw - 2, 1):.1f}" height="{eh:.1f}"/>')
    return (f'<h2>Runs per day</h2><div class="chart"><svg viewBox="0 0 {w} {h}" preserveAspectRatio="none">'
            f'{"".join(bars)}</svg><div class="legend">{esc(rows[0]["d"])} → {esc(rows[-1]["d"])}'
            f'<i style="background:var(--bar)"></i>runs<i style="background:var(--err)"></i>errored or stopped</div></div>')


def models_table(conn, since):
    rows = conn.execute(
        "SELECT s.provider, s.model, COUNT(*) n, SUM(s.status='error') errs, SUM(s.input_tokens) inp, "
        "SUM(s.cache_read) cr, SUM(s.output_tokens) outp, SUM(s.cost) cost, "
        "AVG(CASE WHEN json_extract(s.attrs,'$.approx_timing') IS NULL THEN s.ended_at - s.started_at END) lat, "
        "AVG(s.ttft_ms) ttft FROM spans s JOIN traces t ON t.id = s.trace_id "
        "WHERE s.kind='llm' AND COALESCE(t.started_at,0) >= ? GROUP BY 1, 2 ORDER BY n DESC LIMIT 15",
        (since,)).fetchall()
    body = "".join(
        f"<tr><td>{esc(r['provider'])}</td><td class='mono'>{esc(short(r['model'], 50))}</td>"
        f"<td class='num'>{r['n']:,}</td><td class='num'>{100 * (r['errs'] or 0) / r['n']:.1f}%</td>"
        f"<td class='num'>{100 * (r['cr'] or 0) / max(1, (r['inp'] or 0) + (r['cr'] or 0)):.0f}%</td>"
        f"<td class='num'>{fmt_tokens((r['inp'] or 0) + (r['cr'] or 0))} / {fmt_tokens(r['outp'])}</td>"
        f"<td class='num'>{fmt_dur(int(r['ttft'])) if r['ttft'] else '—'}</td>"
        f"<td class='num'>{fmt_dur(int(r['lat'])) if r['lat'] else '—'}</td>"
        f"<td class='num'>${r['cost'] or 0:,.2f}</td></tr>" for r in rows)
    return ("<table><tr><th>Provider</th><th>Model</th><th class=num>Calls</th><th class=num>Errors</th>"
            "<th class=num>Cache hit</th><th class=num>Tokens in / out</th><th class=num>TTFT</th>"
            f"<th class=num>Latency</th><th class=num>Cost</th></tr>{body}</table>"
            "<p class='muted'>TTFT and latency come from the live pi extension; imported sessions only have "
            "approximate timings and are left out.</p>")


def runs_table(rows, reasons=None):
    if not rows:
        return '<p class="muted">Nothing here.</p>'
    body = []
    for r in rows:
        extra = f'<div class="reasons">{esc(", ".join(reasons[r["id"]]))}</div>' if reasons else ""
        errs = f' <span style="color:var(--err)">({r["tool_errors"]})</span>' if r["tool_errors"] else ""
        body.append(
            f"<tr><td class='mono' style='white-space:nowrap'>{fmt_ts(r['started_at'])}</td>"
            f"<td>{trace_link(r['id'], short(r['input'], 110) or '(empty)')}{extra}</td><td>{pill(r['status'])}</td>"
            f"<td class='mono'>{esc(short((r['model'] or '').split('/')[-1], 28))}</td>"
            f"<td class='num'>{r['llm_calls']}</td>"
            f"<td class='num'>{r['tool_calls']}{errs}</td>"
            f"<td class='num'>${r['cost'] or 0:.2f}</td><td>{verdict_pill(r['verdict'])}</td></tr>")
    return ("<table><tr><th>Started</th><th>Prompt</th><th>Status</th><th>Model</th><th class=num>Calls</th>"
            f"<th class=num>Tools (err)</th><th class=num>Cost</th><th>Review</th></tr>{''.join(body)}</table>")


def traces_page(conn, qs):
    f = {k: (qs.get(k) or [""])[0] for k in ("q", "status", "verdict", "model", "session", "offset")}
    where, args = ["1=1"], []
    if f["q"]:
        where.append("(input LIKE ? OR output LIKE ? OR id IN (SELECT trace_id FROM spans WHERE input LIKE ? OR output LIKE ?))")
        args += [f"%{f['q']}%"] * 4
    if f["status"]:
        where.append("status = ?")
        args.append(f["status"])
    if f["verdict"] == "unreviewed":
        where.append("verdict IS NULL")
    elif f["verdict"]:
        where.append("verdict = ?")
        args.append(f["verdict"])
    if f["model"]:
        where.append("model LIKE ?")
        args.append(f"%{f['model']}%")
    if f["session"]:
        where.append("session_id = ?")
        args.append(f["session"])
    offset = query_int(qs, "offset", 0)
    if offset < 0:
        raise ValueError("offset must be an integer")
    sql = " AND ".join(where)
    total = conn.execute(f"SELECT COUNT(*) FROM trace_stats WHERE {sql}", args).fetchone()[0]
    rows = conn.execute(f"SELECT * FROM trace_stats WHERE {sql} ORDER BY started_at DESC LIMIT 100 OFFSET ?",
                        args + [offset]).fetchall()

    def sel(name, opts):
        return f'<select name="{name}">' + "".join(
            f'<option value="{esc(v)}" {"selected" if f[name] == v else ""}>{esc(l)}</option>' for v, l in opts) + "</select>"

    form = (f'<form class="filters" method="get"><input name="q" placeholder="search prompts, outputs, tool calls" '
            f'value="{esc(f["q"])}" style="flex:1;min-width:240px">'
            + sel("status", [("", "any status"), ("ok", "ok"), ("error", "error"), ("aborted", "aborted")])
            + sel("verdict", [("", "any review"), ("unreviewed", "unreviewed"), ("pass", "pass"), ("fail", "fail")])
            + f'<input name="model" placeholder="model" value="{esc(f["model"])}" style="width:140px">'
            + (f'<input type="hidden" name="session" value="{esc(f["session"])}">' if f["session"] else "")
            + '<button>Filter</button></form>')
    nxt = ""
    if offset + 100 < total:
        nxt = f'<p><a href="/traces?{urlencode({**{k: v for k, v in f.items() if v}, "offset": offset + 100})}">next 100 →</a></p>'
    title = f"Runs in session {f['session'][:13]}…" if f["session"] else "Runs"
    return page("Runs", f'<h1>{esc(title)} <span class="muted" style="font-weight:400;font-size:13px">'
                f'{total:,} matching</span></h1>{form}{runs_table(rows)}{nxt}', "/traces")


def trace_page(conn, tid, qs):
    t = conn.execute("SELECT * FROM trace_stats WHERE id = ?", (tid,)).fetchone()
    if t is None:
        return None
    spans = conn.execute("SELECT * FROM spans WHERE trace_id = ? ORDER BY seq, started_at", (tid,)).fetchall()
    in_review = (qs.get("review") or [""])[0] == "1"
    sess = conn.execute("SELECT * FROM sessions WHERE id = ?", (t["session_id"],)).fetchone()
    neighbors = conn.execute(
        "SELECT id FROM traces WHERE session_id = ? ORDER BY started_at", (t["session_id"],)).fetchall()
    ids = [r[0] for r in neighbors]
    pos = ids.index(tid) if tid in ids else -1
    prev_link = trace_link(ids[pos - 1], "← previous run") if pos > 0 else ""
    next_link = trace_link(ids[pos + 1], "next run →") if 0 <= pos < len(ids) - 1 else ""
    following = conn.execute("SELECT input FROM traces WHERE id = ?", (ids[pos + 1],)).fetchone()[0] \
        if 0 <= pos < len(ids) - 1 else None

    dur = (t["ended_at"] or 0) - (t["started_at"] or 0)
    meta = [("Status", pill(t["status"])), ("Started", esc(fmt_ts(t["started_at"]))), ("Duration", esc(fmt_dur(dur))),
            ("Model", f"<span class=mono>{esc(t['model'])}</span>"),
            ("Calls", f"{t['llm_calls']} model · {t['tool_calls']} tool ({t['tool_errors']} failed)"),
            ("Tokens", f"{fmt_tokens((t['input_tokens'] or 0) + (t['cache_read'] or 0))} in "
                       f"({fmt_tokens(t['cache_read'])} cached) · {fmt_tokens(t['output_tokens'])} out"),
            ("Cost", f"${t['cost'] or 0:.4f}"), ("Directory", f"<span class=mono>{esc(t['cwd'])}</span>"),
            ("Session", f'<a href="/traces?session={quote(t["session_id"] or "")}">'
                        f'{esc((sess["name"] if sess and sess["name"] else t["session_id"] or "")[:40])}</a> '
                        f'<span class=muted>({esc(sess["source"] if sess else "?")})</span>')]
    meta_html = "<table>" + "".join(f"<tr><th style='width:110px'>{a}</th><td>{b}</td></tr>" for a, b in meta) + "</table>"

    main = [f'<p class="muted">{prev_link} {"·" if prev_link and next_link else ""} {next_link} · '
            f'<a href="/trace/{quote(tid, safe="")}.md">Markdown transcript</a></p>',
            f'<h2 style="margin-top:6px">Prompt</h2><div class="prompt">{esc(t["input"])}</div>']
    if following is not None:
        flag = ' <span class="pill error">looks like a correction</span>' if review.CORRECTION.match(following or "") else ""
        main.append(f'<p class="muted">Your next message: “{esc(short(following, 160))}”{flag}</p>')
    main.append("<h2>Timeline</h2>" + waterfall(t, spans))
    main.append("<h2>Steps</h2>" + "".join(span_detail(s) for s in spans))
    if t["output"]:
        main.append(f'<h2>Final answer</h2><div class="prompt">{esc(t["output"])}</div>')

    side = [meta_html, annotate_form(conn, tid, in_review)]
    flash = '<div class="flash">Saved.</div>' if (qs.get("saved") or [""])[0] else ""
    body = (f'{flash}<h1>{esc(short(t["input"], 120)) or "Run"}</h1><div class="grid2"><div>{"".join(main)}</div>'
            f'<div style="position:sticky;top:60px">{"".join(side)}</div></div>')
    return page("Run", body, "/review" if in_review else "/traces")


def waterfall(t, spans):
    if not spans:
        return '<p class="muted">No steps recorded.</p>'
    start = min([s["started_at"] for s in spans if s["started_at"]] + [t["started_at"] or 0]) or 0
    end = max([s["ended_at"] or s["started_at"] or 0 for s in spans] + [t["ended_at"] or 0])
    total = max(1, end - start)
    rows = []
    for s in spans[:400]:
        a = (s["started_at"] or start) - start
        b = (s["ended_at"] or s["started_at"] or start) - start
        cls = "tool" if s["kind"] == "tool" else ""
        if s["status"] == "error":
            cls += " error"
        label = f"{s['name']}" if s["kind"] == "tool" else f"model: {(s['model'] or s['name'] or '').split('/')[-1]}"
        if s["kind"] == "compaction":
            label = "compaction"
        ind = "indent" if s["kind"] == "tool" else ""
        rows.append(f'<div class="row"><div class="name {ind}" title="{esc(label)}">'
                    f'<a href="#span-{esc(s["id"])}">{esc(label)}</a></div><div class="lane">'
                    f'<div class="bar {cls}" style="left:{100 * a / total:.2f}%;width:{100 * max(b - a, 0) / total:.2f}%">'
                    f'</div></div><div class="mono muted" style="text-align:right">{fmt_dur(b - a)}</div></div>')
    more = f'<p class="muted">…{len(spans) - 400} more steps not drawn.</p>' if len(spans) > 400 else ""
    approx = any(load_attrs(s["attrs"]).get("approx_timing") for s in spans[:5])
    note = '<p class="muted">Imported from a session file: timings are approximate.</p>' if approx else ""
    return f'<div class="wf">{"".join(rows)}</div>{more}{note}'


def span_detail(s):
    attrs = load_attrs(s["attrs"])
    dur = fmt_dur((s["ended_at"] or 0) - (s["started_at"] or 0)) if s["ended_at"] and s["started_at"] else ""
    if s["kind"] == "llm":
        title = f"<b>model</b> <span class=mono>{esc((s['model'] or '').split('/')[-1])}</span>"
        facts = (f"{fmt_tokens((s['input_tokens'] or 0) + (s['cache_read'] or 0))} in · {fmt_tokens(s['output_tokens'])}"
                 f" out · stop: {esc(s['stop_reason'])}" + (f" · TTFT {fmt_dur(s['ttft_ms'])}" if s["ttft_ms"] else ""))
        calls = attrs.get("tool_calls") or []
        body = ""
        if s["error"]:
            body += f"<b style='color:var(--err)'>Error</b><pre>{esc(s['error'])}</pre>"
        if s["output"]:
            body += f"<pre>{esc(s['output'])}</pre>"
        if calls:
            body += f"<p class=muted>Requested: {esc(', '.join(calls))}</p>"
        if attrs.get("http_errors"):
            body += f"<p class=muted>HTTP errors before success: {esc(attrs['http_errors'])}</p>"
        open_ = " open" if s["status"] == "error" else ""
    elif s["kind"] == "tool":
        title = f"<b>tool</b> <span class=mono>{esc(s['name'])}</span>"
        facts = esc(short(s["input"], 90))
        body = f"<div class=muted>arguments</div><pre>{esc(s['input'])}</pre>"
        body += f"<div class=muted>result</div><pre>{esc(s['output'])}</pre>"
        open_ = " open" if s["status"] == "error" else ""
    else:
        title, facts, body, open_ = f"<b>{esc(s['kind'])}</b>", esc(json.dumps(attrs)), "", ""
    return (f'<details class="span {esc(s["kind"])}" id="span-{esc(s["id"])}"{open_}><summary>{pill(s["status"])} {title}'
            f'<span class="muted">{facts}</span><span class="muted mono" style="margin-left:auto">{dur}</span>'
            f'</summary><div class="body">{body}</div></details>')


def annotate_form(conn, tid, in_review):
    a = db.latest_annotation(conn, tid)
    labels = json.loads(a["labels"]) if a else []
    known = review.all_labels(conn)
    chips = "".join(f'<span onclick="addLabel(this.textContent)">{esc(l)}</span>' for l in known[:24])
    v = a["verdict"] if a else None
    radios = "".join(
        f'<label style="margin-right:12px"><input type="radio" name="verdict" value="{val}" '
        f'{"checked" if v == val else ""}> {lab}</label>'
        for val, lab in (("pass", "pass"), ("fail", "fail"), ("", "unsure")))
    hist = conn.execute("SELECT COUNT(*) FROM annotations WHERE trace_id = ?", (tid,)).fetchone()[0]
    return f"""
<div class="card" style="margin-top:12px"><b>Your review</b>
<form method="post" action="/annotate/{quote(tid, safe='')}">
<input type="hidden" name="review" value="{'1' if in_review else ''}">
<p style="margin:8px 0">{radios}</p>
<textarea name="note" rows="4" placeholder="The first thing that went wrong (or why it was fine)">{esc(a['note'] if a else '')}</textarea>
<input name="labels" id="labels" value="{esc(', '.join(labels))}" placeholder="failure labels, comma separated"
  style="width:100%;margin-top:6px">
<div class="labels" style="margin-top:4px">{chips}</div>
<p style="margin:8px 0 0"><button class="primary">{'Save and next' if in_review else 'Save'}</button>
{'<a href="/review/next" style="margin-left:10px">skip</a>' if in_review else ''}</p>
<p class="muted" style="font-size:12px;margin:6px 0 0">{hist} saved review(s) for this run. Note only the first
failure: later problems usually follow from it.</p>
</form></div>
<script>function addLabel(l){{const i=document.getElementById('labels');const cur=i.value.split(',').map(s=>s.trim()).filter(Boolean);
if(!cur.includes(l)){{cur.push(l)}};i.value=cur.join(', ')}}</script>"""


def review_page(conn, qs):
    items = review.queue(conn, limit=60, seed=int(time.time() // 3600))
    reviewed = conn.execute("SELECT COUNT(DISTINCT trace_id) FROM annotations").fetchone()[0]
    intro = (f'<h1>Review queue</h1><p>You have reviewed <b>{reviewed}</b> runs. Aim for 30 to start, then group your '
             'notes on the <a href="/taxonomy">Taxonomy</a> page. For each run: pass or fail, and one sentence on the '
             'first thing that went wrong.</p><p class="muted">Likely failures come first; every fourth run is random '
             'so you also find problems no rule knows about.</p>')
    if not items:
        return page("Review", intro + "<p>Queue is empty.</p>", "/review")
    start = f'<p><a href="/trace/{quote(items[0]["trace"]["id"], safe="")}?review=1"><button class="primary">Start reviewing →</button></a></p>'
    reasons = {i["trace"]["id"]: i["reasons"] for i in items}
    return page("Review", intro + start + runs_table([i["trace"] for i in items], reasons), "/review")


def insight_card(i):
    ev = ""
    if i.evidence:
        ev = "<ul>" + "".join(f"<li>{trace_link(tid, label)}</li>" for label, tid in i.evidence) + "</ul>"
    return (f'<div class="card insight"><div class="sev {esc(i.severity)}">{esc(i.severity)} · {esc(i.rule)}</div>'
            f'<h3>{esc(i.title)}</h3><p class="muted">{esc(i.detail)}</p><p><b>Try:</b> {esc(i.recommendation)}</p>{ev}</div>')


def insights_page(conn, qs):
    days, since = window(qs)
    items = insights.run(conn, since)
    body = (f'<h1>Insights <span class="muted" style="font-size:13px;font-weight:400">{window_links(days, "/insights")}'
            '</span></h1><p class="muted">Rules over your traces that point at runs worth reading. They find symptoms; '
            'reviewing runs finds causes.</p>' + ("".join(insight_card(i) for i in items) or "<p>Nothing flagged.</p>"))
    return page("Insights", body, "/insights")


def taxonomy_page(conn, qs):
    tx = review.taxonomy(conn)
    c = tx["counts"]
    out = [f'<h1>Failure taxonomy</h1><div class="tiles">'
           f'<div class="tile"><div class="k">Reviewed</div><div class="v">{tx["reviewed"]}</div></div>'
           f'<div class="tile"><div class="k">Pass</div><div class="v">{c["pass"]}</div></div>'
           f'<div class="tile"><div class="k">Fail</div><div class="v">{c["fail"]}</div></div>'
           f'<div class="tile"><div class="k">Fail rate</div><div class="v">'
           f'{100 * c["fail"] / max(1, c["pass"] + c["fail"]):.0f}%</div></div></div>']
    if tx["labels"]:
        fails = max(1, c["fail"])
        out.append("<h2>Categories</h2><table><tr><th>Label</th><th class=num>Runs</th><th class=num>% of fails</th>"
                   "<th>Recent notes</th></tr>")
        for label, rows in tx["labels"]:
            notes = "".join(f"<div>{trace_link(r['trace_id'], short(r['note'] or r['input'], 100))}</div>" for r in rows[:4])
            n_fail = sum(1 for r in rows if r["verdict"] == "fail")
            out.append(f"<tr><td><b>{esc(label)}</b></td><td class=num>{len(rows)}</td>"
                       f"<td class=num>{100 * n_fail / fails:.0f}%</td><td>{notes}</td></tr>")
        out.append("</table>")
    else:
        out.append('<p class="muted">No labels yet. Review some runs, then come back and give the failures labels.</p>')
    if tx["unlabeled_fails"]:
        out.append(f"<h2>Failures without a label ({len(tx['unlabeled_fails'])})</h2><table>")
        out += [f"<tr><td>{trace_link(r['trace_id'], short(r['note'] or r['input'], 140))}</td></tr>"
                for r in tx["unlabeled_fails"][:40]]
        out.append("</table>")
    out.append('<h2>Group notes with a model</h2><p class="muted">After 20-30 failure notes, paste this into any model '
               'to propose categories. Check its grouping against the runs before you adopt it.</p>'
               f'<textarea rows="10" readonly onclick="this.select()">{esc(review.clustering_prompt(conn))}</textarea>')
    return page("Taxonomy", "".join(out), "/taxonomy")


# --- handler ----------------------------------------------------------------------------

class SameOrigin:
    """Reject cross-origin writes and DNS-rebinding Host headers.

    Browsers attach Origin on cross-site POSTs and will not let the page choose
    the value. Compare that origin to Host, and use Referer when Origin is
    absent. Origin "null" is a cross-site signal and is rejected. The review
    form is a browser POST, so /annotate/ requires Origin or Referer. API
    clients such as the pi extension, curl, and OTLP exporters send neither
    header and stay allowed. A matching Origin is not enough on its own: Host
    must be localhost, 127.0.0.1, ::1, or the address serve() was given, on
    the bound port.
    """

    LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1"})

    @staticmethod
    def host_allowed(headers, bind_host, bind_port) -> bool:
        return SameOrigin._allowed_host(headers.get("Host"), bind_host, bind_port)

    @staticmethod
    def permitted(headers, bind_host, bind_port, require_origin=False) -> bool:
        if not SameOrigin.host_allowed(headers, bind_host, bind_port):
            return False
        origin = (headers.get("Origin") or "").strip()
        referer = (headers.get("Referer") or headers.get("Referrer") or "").strip()
        if origin.lower() == "null":
            return False
        if not origin and not referer:
            return not require_origin
        host = headers.get("Host")
        return SameOrigin._matches(origin or referer, host)

    @staticmethod
    def _hostname(host) -> str:
        host = (host or "").strip().lower()
        if host.startswith("["):
            end = host.find("]")
            return host[1:end] if end != -1 else ""
        if host.count(":") == 1:
            name, port = host.rsplit(":", 1)
            if port.isdigit():
                return name
        return host

    @staticmethod
    def _host_port(host):
        host = (host or "").strip()
        if host.startswith("["):
            end = host.find("]")
            if end == -1:
                return None
            rest = host[end + 1:]
            if rest.startswith(":") and rest[1:].isdigit():
                return int(rest[1:])
            return None
        if host.count(":") == 1:
            _, port = host.rsplit(":", 1)
            if port.isdigit():
                return int(port)
        return None

    @staticmethod
    def _allowed_host(host, bind_host, bind_port) -> bool:
        name = SameOrigin._hostname(host)
        if not name:
            return False
        port = SameOrigin._host_port(host)
        if port is not None and bind_port is not None and port != int(bind_port):
            return False
        if name in SameOrigin.LOOPBACK:
            return True
        bind = SameOrigin._hostname(bind_host)
        return bool(bind) and name == bind

    @staticmethod
    def _matches(url, host) -> bool:
        host = (host or "").strip().lower()
        if not host or url.lower() == "null":
            return False
        parts = urlparse(url)
        if parts.scheme.lower() != "http" or not parts.netloc:
            return False
        return parts.netloc.lower() == host


class Handler(BaseHTTPRequestHandler):
    server_version = "tracelite"
    db_path: Path = db.default_path()
    bind_host = "127.0.0.1"

    def log_message(self, fmt, *args):  # quiet by default
        if self.server.verbose:  # type: ignore[attr-defined]
            super().log_message(fmt, *args)

    def _conn(self):
        return db.connect(self.db_path, init=False)

    def _send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj), "application/json")

    def _redirect(self, loc):
        self._send(303, "", headers={"Location": loc})

    def _body(self):
        encoding = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in encoding:
            raise ValueError("chunked bodies are not supported")
        raw_len = self.headers.get("Content-Length")
        if raw_len in (None, ""):
            n = 0
        else:
            try:
                n = int(raw_len)
            except ValueError as exc:
                raise ValueError("invalid Content-Length") from exc
        if n < 0:
            raise ValueError("invalid Content-Length")
        if n > 64 * 1024 * 1024:
            raise ValueError("body too large")
        return self.rfile.read(n)

    def _bound_port(self):
        return self.server.server_address[1]

    def do_GET(self):
        if not SameOrigin.host_allowed(self.headers, self.bind_host, self._bound_port()):
            return self._send(403, "forbidden host", "text/plain")
        url = urlparse(self.path)
        qs = parse_qs(url.query)
        conn = self._conn()
        try:
            p = url.path
            if p == "/api/health":
                return self._json(200, {"ok": True, "db": str(self.db_path)})
            if p == "/api/insights":
                _, since = window(qs)
                return self._json(200, [i.__dict__ for i in insights.run(conn, since)])
            if p == "/":
                return self._send(200, overview(conn, qs))
            if p == "/traces":
                return self._send(200, traces_page(conn, qs))
            if p == "/review":
                return self._send(200, review_page(conn, qs))
            if p == "/review/next":
                items = review.queue(conn, limit=1, seed=int(time.time()))
                if not items:
                    return self._redirect("/review")
                return self._redirect(f'/trace/{quote(items[0]["trace"]["id"], safe="")}?review=1')
            if p == "/insights":
                return self._send(200, insights_page(conn, qs))
            if p == "/taxonomy":
                return self._send(200, taxonomy_page(conn, qs))
            if p.startswith("/trace/"):
                tid = unquote(p[len("/trace/"):])
                if tid.endswith(".md"):
                    try:
                        return self._send(200, review.transcript(conn, tid[:-3]), "text/markdown; charset=utf-8")
                    except KeyError:
                        return self._send(404, "not found", "text/plain")
                html_ = trace_page(conn, tid, qs)
                return self._send(200, html_) if html_ else self._send(404, page("Not found", "<h1>Run not found</h1>"))
            return self._send(404, page("Not found", "<h1>Not found</h1>"))
        except ValueError as exc:
            return self._send(400, page("Bad request", f"<h1>Bad request</h1><p>{esc(exc)}</p>"))
        except Exception:
            traceback.print_exc()
            return self._send(500, page("Error", "<h1>Error</h1><p>internal error</p>"))
        finally:
            conn.close()

    def do_POST(self):
        url = urlparse(self.path)
        require_origin = url.path.startswith("/annotate/")
        if not SameOrigin.permitted(self.headers, self.bind_host, self._bound_port(), require_origin):
            return self._json(403, {"error": "cross-origin request rejected"})
        conn = self._conn()
        try:
            raw = self._body()
            if url.path == "/api/ingest":
                payload = json.loads(raw or b"{}")
                if not isinstance(payload, dict):
                    raise ValueError("body must be a JSON object")
                records = payload.get("records", [])
                if not isinstance(records, list) or any(not isinstance(r, dict) for r in records):
                    raise ValueError("records must be a list of objects")
                n = db.ingest(conn, records)
                return self._json(200, {"ok": True, "written": n})
            if url.path == "/v1/traces":
                if "json" not in (self.headers.get("Content-Type") or ""):
                    return self._json(415, {"error": "tracelite accepts OTLP/HTTP JSON only; set "
                                                     "OTEL_EXPORTER_OTLP_PROTOCOL=http/json"})
                payload = json.loads(raw or b"{}")
                if not isinstance(payload, dict):
                    raise ValueError("OTLP body must be a JSON object")
                n = db.ingest(conn, otlp.from_otlp(payload))
                return self._json(200, {"partialSuccess": {}, "written": n})
            if url.path == "/api/annotations":
                a = json.loads(raw or b"{}")
                if not isinstance(a, dict):
                    raise ValueError("body must be a JSON object")
                db.add_annotation(conn, a["trace_id"], a.get("verdict") or None, a.get("note"), a.get("labels"),
                                  a.get("source", "api"))
                return self._json(200, {"ok": True})
            if url.path.startswith("/annotate/"):
                tid = unquote(url.path[len("/annotate/"):])
                form = {k: v[0] for k, v in parse_qs(raw.decode(), keep_blank_values=True).items()}
                labels = [x for x in (form.get("labels") or "").split(",") if x.strip()]
                db.add_annotation(conn, tid, form.get("verdict") or None, form.get("note"), labels, "ui")
                if form.get("review"):
                    return self._redirect("/review/next")
                return self._redirect(f"/trace/{quote(tid, safe='')}?saved=1")
            return self._json(404, {"error": "not found"})
        except (ValueError, KeyError) as exc:
            return self._json(400, {"error": str(exc)})
        except Exception:
            traceback.print_exc()
            return self._json(500, {"error": "internal error"})
        finally:
            conn.close()


def _watch_pi(path, interval, stop):
    while not stop.wait(interval):
        try:
            conn = db.connect(path, init=False)
            pi_import.import_dir(conn, log=lambda *_: None)
            conn.close()
        except Exception:
            traceback.print_exc()


def serve(host="127.0.0.1", port=7411, path=None, watch_pi: float = 0, verbose=False):
    path = Path(path) if path else db.default_path()
    db.connect(path).close()  # create schema
    Handler.db_path = path
    Handler.bind_host = host
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.verbose = verbose  # type: ignore[attr-defined]
    stop = threading.Event()
    if watch_pi:
        threading.Thread(target=_watch_pi, args=(path, watch_pi, stop), daemon=True).start()
    print(f"tracelite on http://{host}:{httpd.server_address[1]}  (db: {path})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        httpd.server_close()
