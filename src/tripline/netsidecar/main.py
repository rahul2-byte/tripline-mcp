"""Sidecar entrypoint: python -m netsidecar.main [config.json]"""
from __future__ import annotations

import asyncio
import signal
import sys

from .config import Config, Ctx
from .dns import start_dns
from .proxy import start_proxy
from .sink import start_sink, start_tls_sink


async def start_all(ctx: Ctx):
    """Start every enabled listener. Returns (closers, ports dict)."""
    cfg = ctx.cfg
    closers, ports = [], {}
    if cfg.proxy_port >= 0:
        s, ports["proxy"] = await start_proxy(ctx)
        closers.append(s)
    if cfg.http_port >= 0:
        s, ports["http"] = await start_sink(ctx)
        closers.append(s)
    if cfg.tls_port >= 0:
        s, ports["tls"] = await start_tls_sink(ctx)
        closers.append(s)
    if cfg.dns_port >= 0:
        t, ports["dns"] = await start_dns(ctx)
        closers.append(t)
    return closers, ports


async def run(cfg: Config) -> None:
    ctx = Ctx.create(cfg)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    closers, ports = await start_all(ctx)
    print("tripline-sidecar ready " + " ".join(f"{k}={v}" for k, v in sorted(ports.items())),
          flush=True)
    await stop.wait()
    for c in closers:
        c.close()
    ctx.writer.close()
    print("tripline-sidecar stopped", flush=True)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    cfg = Config.load(argv[0] if argv else "/etc/tripline/config.json")
    asyncio.run(run(cfg))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
