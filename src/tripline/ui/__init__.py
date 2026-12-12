"""`tripline ui`: local real-time dashboard (TRIP-31). See docs/DASHBOARD.md."""
from __future__ import annotations

import argparse
import sqlite3
import tempfile
import threading
import webbrowser
from pathlib import Path

from ..live import Store


def register(sub) -> None:
    """Add subcommands to the CLI."""
    sp = sub.add_parser("ui", help="local web dashboard of live events and recorded runs "
                                     "(127.0.0.1 only; the printed URL carries a per-run token)")
    sp.add_argument("--port", type=int, default=7321, help="port on 127.0.0.1 (default 7321)")
    sp.add_argument("--db", help="event database (default $TRIPLINE_HOME/live.db)")
    sp.add_argument("--runs", nargs="+", metavar="DIR", help="directories of `tripline run` output (default ./runs)")
    sp.add_argument("--open", action="store_true", help="open the page in a browser")
    sp.add_argument("--demo", action="store_true",
                    help="replay a scripted example in a temporary database; never touches the real one")
    sp.set_defaults(func=_run)


def _run(args: argparse.Namespace) -> int:
    from . import demo
    from .server import make_server

    if args.demo and args.db:
        raise ValueError("--demo cannot be combined with --db: the demo always uses its own temporary database")
    if not 0 <= args.port <= 65535:
        raise ValueError(f"--port must be 0-65535, got {args.port}")
    runs = [Path(d) for d in (args.runs or ["runs"])]
    with tempfile.TemporaryDirectory(prefix="tripline-demo-") as tmp:
        try:
            store = Store(Path(tmp) / "demo.db") if args.demo else Store(args.db)
        except sqlite3.Error as e:
            raise ValueError(f"cannot open the event database {args.db or ''}: {e}") from e
        server = make_server(store, runs, port=args.port, demo=args.demo)
        stop = threading.Event()
        player = None
        if args.demo:
            player = threading.Thread(target=demo.play, args=(store, stop), daemon=True)
            player.start()
        url = server.url  # http://127.0.0.1:<port>/?token=<random per run>
        print(f"tripline ui: {url}  ({'DEMO data, temporary' if args.demo else 'database'}: {store.path})")
        print("Ctrl-C to stop", flush=True)
        if args.open:
            webbrowser.open(url)
        try:
            server.serve_forever()
        finally:
            stop.set()
            if player:
                player.join(timeout=5)
            server.stopping.set()
            server.server_close()
    return 0
