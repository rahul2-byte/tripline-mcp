"""Direct-connection sinks: TCP 80 (plain HTTP, Host header) and optional TCP 443 (SNI only).
Direct connections land here because DNS answers point at the sidecar."""
from __future__ import annotations

import asyncio
import sys

from .config import Ctx, norm_host
from .proxy import MAX_HEAD, make_client_handler


async def start_sink(ctx: Ctx, bind: str | None = None, port: int | None = None):
    server = await asyncio.start_server(make_client_handler(ctx, "sink"), bind or ctx.cfg.bind,
                                        ctx.cfg.http_port if port is None else port, limit=MAX_HEAD)
    return server, server.sockets[0].getsockname()[1]


def parse_sni(data: bytes) -> str | None:
    """Server name from a TLS ClientHello record, or None. Bounds-checked; never raises."""
    try:
        if data[0] != 0x16 or data[5] != 0x01:
            return None
        p = 9 + 2 + 32                       # record(5) + hs hdr(4) + version(2) + random(32)
        p += 1 + data[p]                     # session id
        p += 2 + int.from_bytes(data[p:p + 2], "big")   # cipher suites
        p += 1 + data[p]                     # compression
        end = p + 2 + int.from_bytes(data[p:p + 2], "big")
        p += 2
        while p + 4 <= min(end, len(data)):
            etype = int.from_bytes(data[p:p + 2], "big")
            elen = int.from_bytes(data[p + 2:p + 4], "big")
            if etype == 0:  # server_name
                q = p + 4 + 2
                if data[q] == 0:
                    n = int.from_bytes(data[q + 1:q + 3], "big")
                    name = data[q + 3:q + 3 + n]
                    return norm_host(name.decode("ascii", "replace")) if name else None
            p += 4 + elen
    except IndexError:
        pass
    return None


async def start_tls_sink(ctx: Ctx, bind: str | None = None, port: int | None = None):
    async def on_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(16384), 5)
            host = parse_sni(data) or "unknown"
            ctx.writer.emit({"kind": "http", "source": "sink", "host": host, "port": 443,
                             "method": "TLS", "decision": ctx.cfg.decision(host)})
        except Exception as e:
            print(f"tls sink: {e!r}", file=sys.stderr, flush=True)
        finally:
            writer.close()

    server = await asyncio.start_server(on_client, bind or ctx.cfg.bind,
                                        ctx.cfg.tls_port if port is None else port)
    return server, server.sockets[0].getsockname()[1]
