"""tracelite command line."""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from pathlib import Path

from . import __version__, db, insights, otlp, pi_import, review

DAY = 86_400_000


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tracelite", description="Local trace store and review tool for coding agents.")
    ap.add_argument("--db", help="database path (default ~/.tracelite/traces.db or $TRACELITE_DB)")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the web UI and ingest API")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=7411)
    s.add_argument("--watch-pi", type=float, default=0, metavar="SECONDS",
                   help="re-import changed pi session files every N seconds")
    s.add_argument("-v", "--verbose", action="store_true")

    s = sub.add_parser("import-pi", help="backfill from pi session files")
    s.add_argument("--dir", default=str(pi_import.DEFAULT_DIR))
    s.add_argument("--force", action="store_true", help="re-read files even if unchanged")

    s = sub.add_parser("insights", help="print recommendations")
    s.add_argument("--days", type=int, default=30, help="look back N days (0 = all)")
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("show", help="print a run as Markdown (to paste into an agent)")
    s.add_argument("trace_id")

    s = sub.add_parser("export-otlp", help="send runs to an OTLP/HTTP JSON endpoint (Langfuse, Phoenix, a collector)")
    s.add_argument("--endpoint", help="e.g. http://localhost:3000/api/public/otel/v1/traces")
    s.add_argument("--header", action="append", default=[], metavar="K=V")
    s.add_argument("--days", type=int, default=0, help="only runs from the last N days (0 = all)")
    s.add_argument("--no-content", action="store_true", help="send metadata only: no prompts, outputs or tool I/O")
    s.add_argument("--out", help="write the OTLP JSON to a file instead of sending it")
    s.add_argument("--batch", type=int, default=50)

    sub.add_parser("cluster-prompt", help="print a prompt that groups your failure notes into categories")

    args = ap.parse_args(argv)
    path = Path(args.db) if args.db else db.default_path()

    try:
        return _run(args, path)
    except sqlite3.DatabaseError as exc:
        print(f"cannot open database {path}: {exc}", file=sys.stderr)
        return 1
    except KeyError as exc:
        print(f"not found: {exc}", file=sys.stderr)
        return 1


def _run(args, path: Path) -> int:
    if args.cmd == "serve":
        from .server import serve
        serve(args.host, args.port, path, args.watch_pi, args.verbose)
        return 0

    conn = db.connect(path)
    if args.cmd == "import-pi":
        t = time.time()
        stats = pi_import.import_dir(conn, Path(args.dir), args.force, log=lambda m: print(m, file=sys.stderr))
        print(f"{stats['imported']} sessions imported, {stats['unchanged']} unchanged, {stats['live']} captured live "
              f"({stats['records']:,} records, {time.time() - t:.1f}s) → {path}")
    elif args.cmd == "insights":
        since = int(time.time() * 1000) - args.days * DAY if args.days else 0
        items = insights.run(conn, since)
        if args.json:
            print(json.dumps([i.__dict__ for i in items], indent=2))
        for i in [] if args.json else items:
            print(f"[{i.severity.upper()}] {i.title}\n  {i.detail}\n  Try: {i.recommendation}")
            for label, tid in i.evidence:
                print(f"    - {label}  ({tid})")
            print()
    elif args.cmd == "show":
        print(review.transcript(conn, args.trace_id))
    elif args.cmd == "export-otlp":
        since = int(time.time() * 1000) - args.days * DAY if args.days else 0
        ids = [r[0] for r in conn.execute("SELECT id FROM traces WHERE COALESCE(started_at,0) >= ? ORDER BY started_at",
                                          (since,))]
        headers = {}
        for raw in args.header:
            if "=" not in raw:
                print("each --header must be K=V", file=sys.stderr)
                return 2
            key, value = raw.split("=", 1)
            headers[key] = value
        if args.out:
            Path(args.out).write_text(json.dumps(otlp.to_otlp(conn, ids, content=not args.no_content)))
            print(f"wrote {len(ids)} runs to {args.out}")
        elif not args.endpoint:
            print("give --endpoint or --out", file=sys.stderr)
            return 2
        else:
            for i in range(0, len(ids), args.batch):
                otlp.post(args.endpoint, otlp.to_otlp(conn, ids[i:i + args.batch], content=not args.no_content), headers)
                print(f"sent {min(i + args.batch, len(ids))}/{len(ids)}", end="\r")
            print(f"\nsent {len(ids)} runs to {args.endpoint}")
    elif args.cmd == "cluster-prompt":
        print(review.clustering_prompt(conn))
    return 0


if __name__ == "__main__":
    sys.exit(main())
