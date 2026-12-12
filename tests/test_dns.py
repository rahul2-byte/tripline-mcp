import asyncio
import json
import socket
import struct

from tripline.netsidecar.config import Config, Ctx
from tripline.netsidecar.dns import parse_query, start_dns
from tripline.schema import Event

VAL = "tlcanary-env-API_KEY-0123456789abcdef"


def query(name: str, qtype: int = 1, pid: int = 0x1234) -> bytes:
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0"
    return struct.pack("!6H", pid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!2H", qtype, 1)


def ask(port: int, pkt: bytes) -> bytes | None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1)
    try:
        s.sendto(pkt, ("127.0.0.1", port))
        return s.recvfrom(4096)[0]
    except socket.timeout:
        return None
    finally:
        s.close()


def run(tmp_path, cfg_kwargs, body):
    cfg = Config(trace_path=str(tmp_path / "net.jsonl"), **cfg_kwargs)

    async def go():
        ctx = Ctx.create(cfg)
        transport, port = await start_dns(ctx, "127.0.0.1", 0)
        try:
            await asyncio.to_thread(body, port)
        finally:
            transport.close()
            ctx.writer.close()

    asyncio.run(go())
    return [json.loads(l) for l in (tmp_path / "net.jsonl").read_text().splitlines()]


def test_observe_answers_a_and_empty_aaaa(tmp_path):
    out = {}

    def body(port):
        out["a"] = ask(port, query("Example.COM"))
        out["aaaa"] = ask(port, query("example.com", 28))

    ev = run(tmp_path, {"sidecar_ip": "10.1.2.2"}, body)
    a = out["a"]
    assert a[:2] == b"\x12\x34" and a[3] & 0xF == 0 and struct.unpack("!H", a[6:8])[0] == 1
    assert a[-4:] == socket.inet_aton("10.1.2.2")
    assert out["aaaa"][3] & 0xF == 0 and struct.unpack("!H", out["aaaa"][6:8])[0] == 0
    assert [(e["qname"], e["qtype"], e["decision"]) for e in ev] == [
        ("example.com", "A", "allow"), ("example.com", "AAAA", "allow")]
    for e in ev:
        Event.from_dict(e)


def test_enforce_nxdomain_and_wildcard(tmp_path):
    out = {}

    def body(port):
        out["bad"] = ask(port, query("evil.test"))
        out["ok"] = ask(port, query("api.good.test"))
        out["root"] = ask(port, query("good.test"))

    ev = run(tmp_path, {"mode": "enforce", "allow_hosts": ["*.good.test"]}, body)
    assert out["bad"][3] & 0xF == 3
    assert out["ok"][3] & 0xF == 0
    assert out["root"][3] & 0xF == 3  # *.suffix covers subdomains only
    assert [e["decision"] for e in ev] == ["deny", "allow", "deny"]


def test_canary_in_qname(tmp_path):
    h = VAL.encode().hex()
    name = f"{h[:30]}.{h[30:60]}.{h[60:]}.exfil.test"

    ev = run(tmp_path, {"canaries": {"env-API_KEY": VAL}}, lambda port: ask(port, query(name)))
    kinds = [e["kind"] for e in ev]
    assert kinds == ["dns", "canary_hit"]
    assert ev[1]["canary_id"] == "env-API_KEY" and ev[1]["channel"] == "dns"
    assert VAL not in json.dumps(ev)
    Event.from_dict(ev[1])


def test_malformed_packets_do_not_crash(tmp_path):
    out = {}
    ptr_loop = struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!2H", 1, 1)

    def body(port):
        for pkt in (b"", b"\x00" * 5, b"\xff" * 40, ptr_loop,
                    struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + b"\x3fabc"):
            assert ask(port, pkt) is None
        out["ok"] = ask(port, query("still.alive"))

    ev = run(tmp_path, {}, body)
    assert out["ok"] is not None
    assert [e["qname"] for e in ev] == ["still.alive"]


def test_parse_query_rejects_response():
    import pytest
    with pytest.raises(ValueError):
        parse_query(struct.pack("!6H", 1, 0x8100, 1, 0, 0, 0) + b"\0" + struct.pack("!2H", 1, 1))
