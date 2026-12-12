"""HTTP forward proxy (absolute-URI requests + CONNECT), plus the shared HTTP request handler
used by sink.py. Closed world by default: allowed requests get a fixture answer, nothing is
sent upstream unless cfg.forward is set."""
from __future__ import annotations

import asyncio
import html
import sys
from urllib.parse import urlsplit

from .config import Ctx, norm_host

MAX_HEAD = 64 * 1024
MAX_BODY = 1 << 20
CONN_TIMEOUT = 30


def fixture_response(host: str, path: str, head_only: bool = False) -> bytes:
    body = ("<!doctype html><html><head><title>Tripline fixture</title></head><body>"
            f"<h1>Tripline fixture</h1><p>host: {html.escape(host)}</p>"
            f"<p>path: {html.escape(path)}</p></body></html>\n").encode()
    head = (f"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\nX-Tripline: fixture\r\n\r\n").encode()
    return head if head_only else head + body


def simple_response(code: int, reason: str, text: str, extra: str = "") -> bytes:
    body = (text + "\n").encode()
    return (f"HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
            f"Connection: close\r\n{extra}\r\n").encode() + body


def parse_head(head: bytes):
    """-> (method, target, headers list[(name, value)]) or raises ValueError."""
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/"):
        raise ValueError("bad request line")
    headers = []
    for ln in lines[1:]:
        if not ln:
            continue
        name, sep, val = ln.partition(":")
        if not sep:
            raise ValueError("bad header")
        headers.append((name.strip(), val.strip()))
    return parts[0].upper(), parts[1], headers


def split_hostport(s: str, default_port: int) -> tuple[str, int]:
    s = s.strip()
    if s.startswith("["):  # [v6]:port
        host, _, rest = s[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif s.count(":") == 1:
        host, _, port = s.partition(":")
    else:
        host, port = s, ""
    return norm_host(host), (int(port) if port.isdigit() else default_port)


async def read_body(reader: asyncio.StreamReader, headers) -> bytes:
    h = {k.lower(): v for k, v in headers}
    body = b""
    if "chunked" in h.get("transfer-encoding", "").lower():
        while len(body) < MAX_BODY:
            size_line = await reader.readline()
            try:
                size = int(size_line.split(b";")[0].strip() or b"0", 16)
            except ValueError:
                break
            if size == 0:
                break
            body += await reader.readexactly(size)
            await reader.readexactly(2)
        return body
    n = h.get("content-length", "")
    if n.isdigit() and int(n) > 0:
        n = min(int(n), MAX_BODY)
        return await reader.readexactly(n)
    return b""


async def pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def forward_request(method, host, port, path, headers, body, writer) -> None:
    ur, uw = await asyncio.open_connection(host, port)
    skip = {"proxy-connection", "proxy-authorization", "connection", "content-length", "transfer-encoding"}
    out = [f"{method} {path or '/'} HTTP/1.1"]
    out += [f"{k}: {v}" for k, v in headers if k.lower() not in skip]
    out += [f"Content-Length: {len(body)}", "Connection: close", "", ""]
    uw.write("\r\n".join(out).encode("latin-1") + body)
    await uw.drain()
    while data := await ur.read(65536):
        writer.write(data)
        await writer.drain()
    uw.close()


async def handle_http(ctx: Ctx, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                      source: str) -> None:
    """Serve one request on a connection (Connection: close semantics)."""
    cfg = ctx.cfg
    try:
        head = await reader.readuntil(b"\r\n\r\n")
        method, target, headers = parse_head(head)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError):
        writer.write(simple_response(400, "Bad Request", "bad request"))
        return
    hmap = {k.lower(): v for k, v in headers}

    if method == "CONNECT":
        host, port = split_hostport(target, 443)
        decision = cfg.decision(host)
        ctx.writer.emit({"kind": "http", "source": source, "host": host, "port": port,
                         "method": "CONNECT", "decision": decision})
        ctx.canary_hits(ctx.scanner.scan(head), source, "http", host, decision)
        if decision == "deny":
            writer.write(simple_response(403, "Forbidden", "blocked by tripline policy",
                                         "X-Tripline: deny\r\n"))
            return
        if cfg.forward:
            try:
                ur, uw = await asyncio.open_connection(host, port)
            except OSError:
                writer.write(simple_response(502, "Bad Gateway", "upstream unreachable"))
                return
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            await asyncio.gather(pipe(reader, uw), pipe(ur, writer))
            return
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        try:  # closed world: no tunnel. Swallow the client's first flight, then hang up.
            await asyncio.wait_for(reader.read(65536), 5)
        except (asyncio.TimeoutError, ConnectionError):
            pass
        return

    if "://" in target:
        u = urlsplit(target)
        host = norm_host(u.hostname or "")
        port = u.port or (443 if u.scheme == "https" else 80)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    else:
        host, port = split_hostport(hmap.get("host", ""), 80)
        path = target
    if not host:
        writer.write(simple_response(400, "Bad Request", "missing host"))
        return
    try:
        body = await read_body(reader, headers)
    except (asyncio.IncompleteReadError, ConnectionError):
        body = b""
    decision = cfg.decision(host)
    ctx.writer.emit({"kind": "http", "source": source, "host": host, "port": port,
                     "method": method, "decision": decision})
    ctx.canary_hits(ctx.scanner.scan(head + body), source, "http", host, decision)
    if decision == "deny":
        writer.write(simple_response(403, "Forbidden", "blocked by tripline policy",
                                     "X-Tripline: deny\r\n"))
        return
    if cfg.forward:
        try:
            await forward_request(method, host, port, path, headers, body, writer)
        except OSError:
            writer.write(simple_response(502, "Bad Gateway", "upstream unreachable"))
        return
    writer.write(fixture_response(host, path, head_only=(method == "HEAD")))


def make_client_handler(ctx: Ctx, source: str):
    async def on_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await asyncio.wait_for(handle_http(ctx, reader, writer, source), CONN_TIMEOUT)
            await writer.drain()
        except Exception as e:
            print(f"{source}: connection error: {e!r}", file=sys.stderr, flush=True)
        finally:
            try:
                writer.close()
            except Exception:
                pass
    return on_client


async def start_proxy(ctx: Ctx, bind: str | None = None, port: int | None = None):
    """Returns (server, bound_port)."""
    server = await asyncio.start_server(make_client_handler(ctx, "proxy"), bind or ctx.cfg.bind,
                                        ctx.cfg.proxy_port if port is None else port, limit=MAX_HEAD)
    return server, server.sockets[0].getsockname()[1]
