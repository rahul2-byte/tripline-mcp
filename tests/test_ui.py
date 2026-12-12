"""`tripline ui`: endpoints, stream, recorded runs, demo, and the security boundary."""
import argparse
import http.client
import json
import re
import threading
from pathlib import Path

import pytest

from tripline.live import Event, Store
from tripline.ui import demo, register
from tripline.ui.server import STATIC, make_server

HOSTILE = '<img src=x onerror=alert(1)></script>'


@pytest.fixture
def env(tmp_path):
    store = Store(tmp_path / "live.db")
    store.add(Event("s1", "gateway", "tool_call", agent="cursor", server="files", tool="read_file",
                    summary=HOSTILE, decision="allow"))
    store.add(Event("s1", "gateway", "tool_call", agent="cursor", server="files", tool="read_file",
                    detail={"args": {"path": "~/.ssh/id_rsa"}}, decision="block", severity="high",
                    rule="sensitive-path"))
    store.add(Event("s2", "hook", "tool_call", agent="claude-code", model="m1", tool="Bash", decision="warn"))
    runs = tmp_path / "runs"
    run = runs / "evil"
    run.mkdir(parents=True)
    (run / "findings.json").write_text(json.dumps([
        {"rank": 1, "severity": "high", "rule": "network", "item": HOSTILE, "evidence": ["http POST x deny"],
         "blocked": True, "note": "n"}]))
    (run / "trace.json").write_text(json.dumps({
        "trace_version": 1, "mode": "enforce", "seed": 0, "meta": {},
        "server": {"name": "srv", "version": "1", "image": "i", "command": ["x"]},
        "workload": {"name": "w", "calls": [{"tool": "t", "ok": True}]},
        "events": [{"kind": "exec", "source": "strace", "path": "/bin/sh"}]}))
    (runs / "broken").mkdir()
    (runs / "broken" / "findings.json").write_text("{not json")
    (tmp_path / "secret").mkdir()
    (tmp_path / "secret" / "findings.json").write_text("[]")
    (runs / "link").symlink_to(tmp_path / "secret")
    srv = make_server(store, [runs], port=0)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    yield srv, store
    srv.stop()


def tok(srv, path):
    """Append the server's per-run token, as the printed startup URL does."""
    return path + ("&" if "?" in path else "?") + "token=" + srv.token


def req(srv, path, method="GET", headers=None, host=None):
    c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
    c.putrequest(method, tok(srv, path), skip_host=True)
    if host != "":
        c.putheader("Host", host or f"127.0.0.1:{srv.server_port}")
    for k, v in (headers or {}).items():
        c.putheader(k, v)
    c.endheaders()
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, dict(r.getheaders()), body


def get(srv, path):
    status, _, body = req(srv, path)
    assert status == 200, (path, status, body)
    return json.loads(body)


def test_events_and_filters(env):
    srv, _ = env
    assert [e["id"] for e in get(srv, "/api/events")["events"]] == [1, 2, 3]
    assert [e["id"] for e in get(srv, "/api/events?after=1&limit=1")["events"]] == [2]
    assert [e["id"] for e in get(srv, "/api/events?newest=1&limit=2")["events"]] == [2, 3]
    assert [e["id"] for e in get(srv, "/api/events?decision=block&agent=cursor")["events"]] == [2]
    assert get(srv, "/api/events/2")["rule"] == "sensitive-path"
    assert req(srv, "/api/events/99")[0] == 404
    for bad in ("/api/events?evil=1", "/api/events?after=x", "/api/events/abc", "/api/nope"):
        assert req(srv, bad)[0] in (400, 404), bad


def test_sessions_and_stats(env):
    srv, _ = env
    assert [s["session"] for s in get(srv, "/api/sessions")["sessions"]] == ["s2", "s1"]
    s = get(srv, "/api/stats")
    assert s["total"] == {"events": 3, "calls": 3, "blocked": 1, "warned": 1, "sessions": 2}
    assert {a["name"] for a in s["agents"]} == {"cursor", "claude-code"}
    assert sum(b["allow"] + b["warn"] + b["block"] + b["info"] for b in s["activity"]["buckets"]) == 3
    assert s["demo"] is False


def test_runs(env):
    srv, _ = env
    runs = {r["name"]: r for r in get(srv, "/api/runs")["runs"]}
    assert set(runs) == {"evil", "broken"}            # a symlink leaving --runs is not followed
    assert runs["evil"]["findings"] == 1 and runs["evil"]["blocked"] == 1
    assert runs["broken"]["error"]
    one = get(srv, f"/api/runs/{runs['evil']['id']}")
    assert one["findings"][0]["item"] == HOSTILE and one["trace"]["server"] == "srv"
    assert one["trace"]["event_counts"] == {"exec": 1}
    assert req(srv, "/api/runs/999")[0] == 404


def stream(srv, path, n, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
    c.request("GET", tok(srv, path), headers=headers or {})
    r = c.getresponse()
    assert r.status == 200 and r.headers["Content-Type"].startswith("text/event-stream")
    got = []
    while len(got) < n:
        line = r.fp.readline().decode()
        if line.startswith("data: "):
            got.append(json.loads(line[6:]))
    c.close()
    return got


def test_stream_resumes_and_delivers_new_events(env):
    srv, store = env
    assert [e["id"] for e in stream(srv, "/api/stream", 2, {"Last-Event-ID": "1"})] == [2, 3]
    threading.Timer(0.3, lambda: store.add(Event("s3", "hook", "tool_call", tool="late"))).start()
    assert stream(srv, "/api/stream?after=3", 1)[0]["tool"] == "late"


def test_binds_loopback_only(env):
    assert env[0].server_address[0] == "127.0.0.1"


def test_rejects_foreign_hosts(env):
    srv, _ = env
    p = srv.server_port
    for host in ("evil.test", f"evil.test:{p}", "127.0.0.1", f"127.0.0.1:{p + 1}", f"127.0.0.1.evil.test:{p}", ""):
        for path in ("/", "/api/events", "/api/stream"):
            assert req(srv, path, host=host)[0] == 403, (host, path)
    assert req(srv, "/", host=f"localhost:{p}")[0] == 200


def test_get_only_and_no_cors(env):
    srv, _ = env
    for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"):
        assert req(srv, "/api/events", method)[0] == 405, method
    _, headers, _ = req(srv, "/api/events", headers={"Origin": "http://evil.test"})
    assert not any(k.lower().startswith("access-control") for k in headers)


def test_security_headers_and_no_inline_script(env):
    srv, _ = env
    for path in ("/", "/app.js", "/api/events", "/nope"):
        h = req(srv, path)[1]
        csp = h["Content-Security-Policy"]
        assert "default-src 'none'" in csp and "script-src 'self'" in csp and "unsafe" not in csp
        assert h["X-Content-Type-Options"] == "nosniff" and h["X-Frame-Options"] == "DENY"
    html = (STATIC / "index.html").read_text()
    assert re.findall(r"<script\b[^>]*>", html) == ['<script src="/app.js" defer>']
    assert not re.search(r"\son[a-z]+=|\sstyle=|<style|javascript:|https?://(?!www\.w3\.org)", html)


def test_no_path_traversal(env):
    srv, _ = env
    for path in ("/../server.py", "/%2e%2e/server.py", "/..%2fserver.py", "//etc/passwd", "/static/../../cli.py",
                 "/api/runs/..%2f..%2fsecret", "/api/runs/../secret", "/api/runs/-1", "/server.py"):
        status, _, body = req(srv, path)
        assert status == 404 and b"root:" not in body and b"import" not in body, path


def test_event_strings_are_data_only(env):
    srv, _ = env
    _, headers, body = req(srv, "/api/events")
    assert headers["Content-Type"] == "application/json; charset=utf-8"
    assert json.loads(body)["events"][0]["summary"] == HOSTILE
    for js in STATIC.glob("*.js"):
        text = js.read_text()
        assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function", text)


def test_demo_uses_its_own_database(tmp_path, monkeypatch):
    monkeypatch.setenv("TRIPLINE_HOME", str(tmp_path / "home"))
    store = Store(tmp_path / "demo.db")
    stop = threading.Event()
    demo.play(store, stop, delay=0.0, loop=False)
    events = store.events(limit=2000)
    assert events and all(e.session.startswith("demo-") and e.detail["demo"] is True for e in events)
    assert {"allow", "warn", "block"} <= {e.decision for e in events}
    assert not (tmp_path / "home" / "live.db").exists()


def test_cli_registration(tmp_path):
    p = argparse.ArgumentParser()
    register(p.add_subparsers())
    a = p.parse_args(["ui"])
    assert (a.port, a.db, a.runs, a.open, a.demo) == (7321, None, None, False, False) and callable(a.func)
    with pytest.raises(ValueError):
        a = p.parse_args(["ui", "--demo", "--db", str(tmp_path / "x.db")])
        a.func(a)
