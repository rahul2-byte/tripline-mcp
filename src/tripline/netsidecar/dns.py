"""Minimal DNS server (UDP). Own wire parser/encoder, never raises on bad packets."""
from __future__ import annotations

import asyncio
import socket
import struct
import sys

from .config import Ctx, norm_host

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
          33: "SRV", 65: "HTTPS", 255: "ANY"}
NOERROR, FORMERR, NXDOMAIN, NOTIMP = 0, 1, 3, 4


def parse_name(data: bytes, off: int) -> tuple[list[bytes], int]:
    """Return (labels, offset after the name in the original stream). Handles pointers safely."""
    labels: list[bytes] = []
    end = None
    jumps = 0
    total = 0
    while True:
        if off >= len(data):
            raise ValueError("truncated name")
        n = data[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                raise ValueError("truncated pointer")
            ptr = ((n & 0x3F) << 8) | data[off + 1]
            if end is None:
                end = off + 2
            jumps += 1
            if jumps > 8 or ptr >= len(data):
                raise ValueError("bad pointer")
            off = ptr
            continue
        if n & 0xC0:
            raise ValueError("bad label type")
        if off + 1 + n > len(data):
            raise ValueError("truncated label")
        labels.append(data[off + 1:off + 1 + n])
        total += n + 1
        if total > 255:
            raise ValueError("name too long")
        off += 1 + n
    return labels, (end if end is not None else off)


def encode_name(labels: list[bytes]) -> bytes:
    return b"".join(bytes([len(l)]) + l for l in labels) + b"\0"


def parse_query(data: bytes):
    """-> (id, flags, labels, qtype, qclass) or raises ValueError."""
    if len(data) < 12:
        raise ValueError("short packet")
    pid, flags, qd, _an, _ns, _ar = struct.unpack("!6H", data[:12])
    if flags & 0x8000:
        raise ValueError("not a query")
    if qd < 1:
        raise ValueError("no question")
    labels, off = parse_name(data, 12)
    if off + 4 > len(data):
        raise ValueError("truncated question")
    qtype, qclass = struct.unpack("!2H", data[off:off + 4])
    return pid, flags, labels, qtype, qclass


def build_response(pid: int, flags: int, labels: list[bytes], qtype: int, qclass: int,
                   rcode: int, a_ip: str | None = None) -> bytes:
    rd = flags & 0x0100
    rflags = 0x8000 | (flags & 0x7800) | rd | 0x0080 | rcode
    question = encode_name(labels) + struct.pack("!2H", qtype, qclass)
    answer = b""
    if a_ip is not None and rcode == NOERROR and qtype == 1:
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(a_ip)
    header = struct.pack("!6H", pid, rflags, 1, 1 if answer else 0, 0, 0)
    return header + question + answer


class DnsProtocol(asyncio.DatagramProtocol):
    def __init__(self, ctx: Ctx):
        self.ctx = ctx
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport):  # type: ignore[override]
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        try:
            self._handle(data, addr)
        except Exception as e:  # never crash the listener
            print(f"dns: dropped packet from {addr}: {e!r}", file=sys.stderr, flush=True)

    def _handle(self, data: bytes, addr) -> None:
        try:
            pid, flags, labels, qtype, qclass = parse_query(data)
        except ValueError as e:
            print(f"dns: malformed packet from {addr}: {e}", file=sys.stderr, flush=True)
            return
        if flags & 0x7800:  # opcode != QUERY
            self.transport.sendto(build_response(pid, flags, labels, qtype, qclass, NOTIMP), addr)
            return
        qname = norm_host(b".".join(labels).decode("ascii", "replace"))
        decision = self.ctx.cfg.decision(qname)
        self.ctx.writer.emit({"kind": "dns", "source": "dns", "qname": qname,
                              "qtype": QTYPES.get(qtype, f"TYPE{qtype}"), "decision": decision})
        self.ctx.canary_hits(self.ctx.scanner.scan_dns(qname), "dns", "dns", qname, decision)
        if decision == "deny":
            resp = build_response(pid, flags, labels, qtype, qclass, NXDOMAIN)
        else:
            resp = build_response(pid, flags, labels, qtype, qclass, NOERROR, self.ctx.cfg.sidecar_ip)
        self.transport.sendto(resp, addr)


async def start_dns(ctx: Ctx, bind: str | None = None, port: int | None = None):
    """Returns (transport, bound_port)."""
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: DnsProtocol(ctx),
        local_addr=(bind or ctx.cfg.bind, ctx.cfg.dns_port if port is None else port))
    return transport, transport.get_extra_info("sockname")[1]
