"""HTTP server for the dashboard: read-only JSON, one event stream and three static files.

Every event string may come from a hostile MCP server. Nothing here builds HTML from data: the
API returns JSON and the page inserts it as text. The server listens on 127.0.0.1 only, requires
the random per-run token printed in the startup URL (checked in constant time before anything
else, accepted as ?token= or an Authorization: Bearer header), checks the Host header (DNS
rebinding), accepts GET only and sends no CORS headers. The token is never logged and never
written to the database; only its SHA-256 digest is kept for comparison.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from .. import diff
from ..live import Store
from .stats import Aggregate

STATIC = Path(__file__).parent / "static"
FILES = {  # the only paths that map to files: no path from a request is ever joined to a directory
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
}
HEADERS = {
    "Content-Security-Policy": ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                                "img-src 'self' data:; base-uri 'none'; form-action 'none'; "
                                "frame-ancestors 'none'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}
FILTERS = ("session", "source", "kind", "agent", "model", "server", "decision", "severity")
MAX_STREAMS = 32
POLL_S = 0.5
PING_S = 10.0
MAX_RUNS = 200
MAX_JSON = 64 * 1024 * 1024


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, store: Store, run_dirs: list[Path], port: int, demo: bool, token: str | None = None):
        self.store, self.run_dirs, self.demo = store, run_dirs, demo
        self.token = token or secrets.token_urlsafe(32)   # per run, in memory only
        self._token_digest = hashlib.sha256(self.token.encode("utf-8")).digest()
        self.aggregate = Aggregate(store)
        self.stopping = threading.Event()
        self.streams = threading.BoundedSemaphore(MAX_STREAMS)
        super().__init__(("127.0.0.1", port), Handler)
        self.hosts = {f"127.0.0.1:{self.server_port}", f"localhost:{self.server_port}"}

    def authorized(self, token: str | None) -> bool:
        """Constant-time check of the per-run token; only its digest is kept around."""
        if not token:
            return False
        try:
            digest = hashlib.sha256(token.encode("utf-8")).digest()
        except UnicodeEncodeError:
            return False
        return hmac.compare_digest(digest, self._token_digest)

    @property
    def url(self) -> str:
        """The URL printed at startup: it carries the token the browser needs."""
        return f"http://127.0.0.1:{self.server_port}/?token={self.token}"

    def stop(self) -> None:
        self.stopping.set()
        self.shutdown()
        self.server_close()


def make_server(store: Store, run_dirs: list[Path], port: int = 7321, demo: bool = False,
                token: str | None = None) -> Server:
    return Server(store, run_dirs, port, demo, token=token)


class NotFound(Exception):
    pass


def _bearer(header: str | None) -> str | None:
    """The token from an `Authorization: Bearer <token>` header, for non-browser clients."""
    if header and header[:7].lower() == "bearer ":
        return header[7:].strip()
    return None


class Handler(BaseHTTPRequestHandler):
    server: Server
    server_version = "tripline"
    sys_version = ""
    timeout = 30

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass  # request lines are attacker-controlled; keep the terminal quiet

    def end_headers(self) -> None:
        for name, value in HEADERS.items():
            self.send_header(name, value)
        super().end_headers()

    def _send(self, status: int, body: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, value: object, status: int = 200) -> None:
        self._send(status, json.dumps(value, default=str).encode(), "application/json; charset=utf-8")

    def _refuse(self) -> None:
        self._json({"error": "only GET is supported"}, 405)

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = _refuse

    def do_GET(self) -> None:
        try:
            url = urlsplit(self.path)
            query = dict(parse_qsl(url.query, max_num_fields=20))
        except ValueError:
            self._json({"error": "bad request"}, 400)
            return
        token = query.pop("token", None) or _bearer(self.headers.get("Authorization"))
        if not self.server.authorized(token):
            self._json({"error": "forbidden: open the URL that `tripline ui` printed at startup"}, 403)
            return
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or hosts[0].strip().lower() not in self.server.hosts:
            self._json({"error": "forbidden: open this dashboard as 127.0.0.1 or localhost"}, 403)
            return
        try:
            if url.path in FILES and not url.netloc:
                name, ctype = FILES[url.path]
                body = (STATIC / name).read_bytes()
                self._send(200, self._page(body) if name == "index.html" else body, ctype)
            elif url.path == "/api/stream":
                self._stream(query)
            else:
                self._json(self._api(url.path, query))
        except NotFound:
            self._json({"error": "not found"}, 404)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        except (ValueError, OverflowError) as e:
            self._json({"error": str(e)}, 400)
        except Exception as e:  # a broken database or file must not drop the connection silently
            self._json({"error": f"{type(e).__name__}: {e}"}, 500)

    def _page(self, body: bytes) -> bytes:
        """Serve index.html with the token embedded, so the page's own fetches and event
        stream are authorised when a browser opens the printed URL."""
        token = self.server.token.encode("utf-8")  # urlsafe: no HTML or URL metacharacters
        body = body.replace(b"<title>", b'<meta name="tripline-token" content="' + token + b'"><title>', 1)
        body = body.replace(b'href="/app.css"', b'href="/app.css?token=' + token + b'"')
        body = body.replace(b'src="/app.js"', b'src="/app.js?token=' + token + b'"')
        return body

    def _api(self, path: str, query: dict[str, str]) -> object:
        store = self.server.store
        parts = path.split("/")[1:]
        if parts[:1] != ["api"] or len(parts) not in (2, 3):
            raise NotFound
        name, ident = parts[1], parts[2] if len(parts) == 3 else None
        if name == "events" and ident is None:
            after, limit = int(query.pop("after", 0)), int(query.pop("limit", 200))
            newest = query.pop("newest", "0") == "1"
            unknown = set(query) - set(FILTERS)
            if unknown:
                raise ValueError(f"unknown filter: {', '.join(sorted(unknown))}")
            found = store.events(after=after, limit=limit, newest=newest, **query)
            return {"events": [e.to_dict() for e in found]}
        if name == "events":
            event = store.get(int(ident)) if ident.isascii() and ident.isdigit() else None
            if event is None:
                raise NotFound
            return event.to_dict()
        if name == "sessions" and ident is None:
            return {"sessions": store.sessions(limit=200)}
        if name == "stats" and ident is None:
            return {**store.stats(), **self.server.aggregate.snapshot(query.get("window", "all")),
                    "demo": self.server.demo, "database": str(store.path), "now": time.time()}
        if name == "runs":
            runs = find_runs(self.server.run_dirs)
            if ident is None:
                return {"runs": [summarize_run(k, d, root, full=False) for k, (d, root) in runs.items()],
                        "roots": [str(d.resolve()) for d in self.server.run_dirs]}
            if ident not in runs:
                raise NotFound
            return summarize_run(ident, *runs[ident], full=True)
        raise NotFound

    def _stream(self, query: dict[str, str]) -> None:
        """Server-sent events: everything after Last-Event-ID (or ?after=), then new rows as they land."""
        store = self.server.store
        resume = self.headers.get("Last-Event-ID") or query.get("after")
        if resume is not None:
            last = max(0, int(resume))
        else:
            newest = store.events(limit=1, newest=True)
            last = newest[0].id if newest else 0
        store.events(after=last, limit=1)  # fail with a status code before the stream headers go out
        if not self.server.streams.acquire(blocking=False):
            self._json({"error": "too many open streams"}, 503)
            return
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"retry: 2000\n\n")
            pinged = time.monotonic()
            while not self.server.stopping.is_set():
                batch = store.events(after=last, limit=500)
                for event in batch:
                    last = event.id
                    self.wfile.write(f"id: {event.id}\ndata: {json.dumps(event.to_dict(), default=str)}\n\n".encode())
                if time.monotonic() - pinged > PING_S:
                    self.wfile.write(b": ping\n\n")
                    pinged = time.monotonic()
                self.wfile.flush()
                if len(batch) < 500:
                    self.server.stopping.wait(POLL_S)
        except Exception:
            pass  # client went away, or the database did: the browser reconnects and resumes
        finally:
            self.server.streams.release()


# --- recorded `tripline run` directories -----------------------------------

def _inside(path: Path, root: Path) -> bool:
    """`path` exists and, with symlinks followed, stays under `root`."""
    try:
        return path.exists() and path.resolve().is_relative_to(root)
    except OSError:
        return False


def find_runs(run_dirs: list[Path]) -> dict[str, tuple[Path, Path]]:
    """id -> (run directory, its root): each --runs directory and its immediate subdirectories."""
    found: dict[str, tuple[Path, Path]] = {}
    for base in run_dirs:
        try:
            root = base.resolve()
            candidates = [root, *sorted(p for p in root.iterdir() if p.is_dir())]
        except OSError:
            continue
        for d in candidates:
            if _inside(d, root) and any(_inside(d / f, root) for f in ("findings.json", "trace.json")):
                found[hashlib.sha256(str(d).encode()).hexdigest()[:12]] = (d, root)
            if len(found) >= MAX_RUNS:
                return found
    return found


def _check_size(path: Path) -> Path:
    if path.stat().st_size > MAX_JSON:
        raise ValueError(f"{path.name} is larger than {MAX_JSON // (1024 * 1024)} MB")
    return path


def summarize_run(ident: str, directory: Path, root: Path, *, full: bool) -> dict:
    out: dict = {"id": ident, "name": directory.name, "path": str(directory), "findings": None, "blocked": None,
                 "severities": {}, "trace": None, "error": None, "time": None}
    errors = []
    findings_path, trace_path = directory / "findings.json", directory / "trace.json"
    if _inside(findings_path, root):
        try:
            findings = diff.load_findings(_check_size(findings_path))
            out["time"] = findings_path.stat().st_mtime
            out["findings"] = len(findings)
            out["blocked"] = sum(1 for f in findings if f.blocked)
            for f in findings:
                out["severities"][f.severity] = out["severities"].get(f.severity, 0) + 1
            if full:
                out["findings_list"] = [vars(f) for f in sorted(findings, key=lambda f: f.rank)]
        except (OSError, ValueError, RecursionError) as e:
            errors.append(f"findings.json: {e}")
    if _inside(trace_path, root):
        try:
            d = json.loads(_check_size(trace_path).read_text(encoding="utf-8"))
            counts: dict[str, int] = {}
            for event in d.get("events", []):
                counts[str(event.get("kind"))] = counts.get(str(event.get("kind")), 0) + 1
            work = d.get("workload") or {}
            out["time"] = out["time"] or trace_path.stat().st_mtime
            out["trace"] = {"server": str(d["server"]["name"]), "version": str(d["server"]["version"]),
                            "mode": str(d.get("mode")), "passed": work.get("passed"), "total": work.get("total"),
                            "event_counts": counts}
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
            errors.append(f"trace.json: {type(e).__name__}: {e}")
    out["error"] = "; ".join(errors) or None
    if full:
        if "findings_list" in out:  # the list replaces the count; the count stays under its own name
            out["count"] = out["findings"]
            out["findings"] = out.pop("findings_list")
    return out
