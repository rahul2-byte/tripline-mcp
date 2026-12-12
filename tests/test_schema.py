import pytest

from tripline.schema import Event, ServerSpec, Trace, WorkloadResult, summarize


def _trace():
    ev = [
        Event("file_open", "strace", {"path": "/etc/hosts", "mode": "r"}, pid=7, ts=0.1),
        Event("file_open", "strace", {"path": "/tmp/x", "mode": "rw"}),
        Event("file_open", "strace", {"path": "/nope", "mode": "r", "ok": False}),
        Event("exec", "strace", {"path": "/bin/sh", "argv": ["sh", "-c", "true"]}),
        Event("exec", "strace", {"path": "/usr/local/sbin/sh", "argv": ["sh"], "ok": False}),
        Event("http", "proxy", {"host": "api.example.com", "port": 443, "method": "CONNECT", "decision": "allow"}),
        Event("dns", "dns", {"qname": "API.example.com.", "qtype": "A", "decision": "allow"}),
        Event("connect", "strace", {"family": "unix", "path": "/run/x.sock"}),
        Event("connect", "strace", {"family": "inet", "ip": "203.0.113.7", "port": 443}),
        Event("env_read", "shim-python", {"name": "HOME"}),
    ]
    return Trace(
        server=ServerSpec(name="s", version="1", image="img", command=["s"]),
        mode="observe", seed=3, events=ev,
        workload=WorkloadResult("w", [{"tool": "t", "args": {}, "ok": True}]),
    )


def test_roundtrip(tmp_path):
    t = _trace()
    p = tmp_path / "trace.json"
    t.dump(str(p))
    t2 = Trace.load(str(p))
    assert t2.to_dict() == t.to_dict()
    assert t2.workload.passed == 1


def test_summary_sets():
    s = summarize(_trace().events)
    assert s.files_read == {"/etc/hosts", "/tmp/x"}
    assert s.files_written == {"/tmp/x"}
    assert s.hosts == {"api.example.com:443"}
    assert s.dns == {"api.example.com"}
    assert s.connects == {"203.0.113.7:443"}
    assert s.env == {"HOME"}
    assert s.execs == {"/bin/sh"}


def test_summary_order_free():
    a = summarize(_trace().events).to_dict()
    b = summarize(list(reversed(_trace().events))).to_dict()
    assert a == b


def test_unknown_kind():
    with pytest.raises(ValueError):
        Event("bogus", "x")
