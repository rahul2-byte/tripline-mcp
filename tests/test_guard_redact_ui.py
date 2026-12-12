"""G9 regression tests (TRIP-38).

Part a: the remaining secret shapes are masked before anything is stored
(`{"key": ...}` fields, short passwords, `--flag value` / `--flag=value`), and
redaction stays linear on long hostile input.

Part b: `tripline ui` requires a random per-run token on the page, the static
files, every API endpoint and the event stream.
"""
import hashlib
import hmac
import http.client
import json
import threading
import time
from pathlib import Path

import pytest

from tripline.live import Event, Store, redact
from tripline.ui.server import STATIC, make_server

FAKE_KEY = "9f8e7d6c5b4a3210zz"  # fake secret, not a real credential


# --- part a: secret shapes -------------------------------------------------

@pytest.mark.parametrize("value,secret", [
    ({"key": FAKE_KEY}, FAKE_KEY),
    ({"args": {"command": "true", "key": FAKE_KEY, "password": "hunter2"}}, FAKE_KEY),
    ({"password": "hunter2"}, "hunter2"),                      # 7 chars, under the old threshold
    ({"passphrase": "short"}, "short"),
    ({"note": "token=short"}, "short"),                        # assignment, 5-char value
    ({"note": "--password=hunter2"}, "hunter2"),               # --flag=value in a string
    (["npx", "-y", "srv", "--key", FAKE_KEY], FAKE_KEY),       # --flag value in an argv list
    (["srv", "--password=hunter2"], "hunter2"),
    (["srv", "--token", "abc123xy"], "abc123xy"),
    ({"session_start": {"command": ["npx", "srv", "--token", "abc123xy"]}}, "abc123xy"),
])
def test_g9_secret_shapes_are_masked(value, secret):
    out, hits = redact(value)
    assert secret not in json.dumps(out, default=str), (value, out)
    assert hits, value


def test_g9_shapes_are_masked_in_the_database_file_itself(tmp_path):
    db = tmp_path / "live.db"
    store = Store(db)
    e = store.add(Event("s1", "gateway", "tool_call", tool="run", summary=f"run --key {FAKE_KEY}",
                        detail={"args": {"command": "true", "key": FAKE_KEY, "password": "hunter2"}},
                        decision="warn", severity="high", rule="secret-in-arguments"))
    raw = db.read_bytes()
    assert FAKE_KEY.encode() not in raw and b"hunter2" not in raw
    got = store.get(e.id)
    assert got.detail["redacted"] and FAKE_KEY not in json.dumps(got.to_dict())


def test_ordinary_values_are_not_over_redacted():
    # Chosen trade-off: a field named exactly "key" (or ending in _key/-key) is treated as
    # secret only when its value is >= 8 characters, so a sort key like {"key": "name"}
    # stays readable while {"key": "9f8e7d6c5b4a3210zz"} is masked.
    out, hits = redact({"key": "name", "sort": "name", "monkey": "business", "author": "Ada Lovelace",
                        "token": "", "path": "/tmp/x", "mode": "monitor"})
    assert out == {"key": "name", "sort": "name", "monkey": "business", "author": "Ada Lovelace",
                   "token": "", "path": "/tmp/x", "mode": "monitor"}
    assert hits == []


def test_key_like_field_with_a_long_value_is_masked_but_monkey_is_not():
    out, hits = redact({"key": "created_at", "sort_key": "updated_at", "monkey": "business123",
                        "api_key": "abcd1234"})
    assert out["key"] == "[redacted:named-field]" and out["sort_key"] == "[redacted:named-field]"
    assert out["api_key"] == "[redacted:named-field]"
    assert out["monkey"] == "business123"      # "monkey" is not a key-like name
    assert "named-field" in hits


def test_flag_value_pairs_in_long_strings_are_masked():
    out, hits = redact("run srv --password hunter2 --key " + FAKE_KEY + " --verbose out.txt")
    text = json.dumps(out)
    assert "hunter2" not in text and FAKE_KEY not in text
    assert "out.txt" in text                    # a non-secret flag's value is kept
    assert "flag" in hits or "assignment" in hits


def _hostile(n: int) -> str:
    unit = ("--password=aaaaaaaaaaaaaaaa --key bbbbbbbbbbbbbbbbbbbb token=cccccccccccc "
            "secret: dddddddddddddddd x" + "y" * 200 + " password=eeeeeeeeeeeeeeee "
            "-----BEGIN PRIVATE KEY----- " + "a" * 100 + " ")
    return (unit * (n // len(unit) + 1))[:n]


def test_redaction_stays_linear_on_long_hostile_input():
    small, big = _hostile(128_000), _hostile(1_024_000)
    t0 = time.perf_counter()
    redact({"x": small})
    t_small = time.perf_counter() - t0
    t0 = time.perf_counter()
    redact({"x": big})
    t_big = time.perf_counter() - t0
    assert t_big < 3.0, f"1 MB of hostile input took {t_big:.2f}s"
    assert t_big < 12 * t_small + 1.0, f"not linear: {t_small:.3f}s for 128 KB vs {t_big:.3f}s for 1 MB"


# --- part b: the dashboard requires a per-run token ------------------------

@pytest.fixture
def ui_env(tmp_path):
    store = Store(tmp_path / "live.db")
    store.add(Event("s1", "gateway", "tool_call", agent="cursor", tool="read_file",
                    summary="read a file", decision="allow"))
    srv = make_server(store, [tmp_path], port=0)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    yield srv, store
    srv.stop()


def req(srv, path, method="GET", headers=None, host=None, token="omit"):
    c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
    c.putrequest(method, path, skip_host=True)
    if host != "":
        c.putheader("Host", host or f"127.0.0.1:{srv.server_port}")
    if token != "omit":
        c.putheader("Authorization", "Bearer " + token)
    for k, v in (headers or {}).items():
        c.putheader(k, v)
    c.endheaders()
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, dict(r.getheaders()), body


def with_token(srv, path):
    return path + ("&" if "?" in path else "?") + "token=" + srv.token


def test_requests_without_a_token_are_refused(ui_env):
    srv, _ = ui_env
    for path in ("/", "/app.js", "/app.css", "/api/events", "/api/events/1", "/api/sessions",
                 "/api/stats", "/api/runs", "/api/stream?after=0"):
        status, _, body = req(srv, path)
        assert status == 403, (path, status)
        assert srv.token.encode() not in body      # the refusal must not echo the token
    assert req(srv, "/api/events", token="wrong-token")[0] == 403


def stream_status(srv, path):
    """Status of the (never-ending) event stream, without reading its body."""
    c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
    c.request("GET", path)
    r = c.getresponse()
    status, ctype = r.status, r.headers["Content-Type"]
    c.close()
    return status, ctype


def test_valid_token_in_the_query_grants_page_and_api(ui_env):
    srv, _ = ui_env
    for path in ("/", "/app.js", "/app.css", "/api/events", "/api/events/1", "/api/sessions",
                 "/api/stats", "/api/runs"):
        status, _, _ = req(srv, with_token(srv, path))
        assert status == 200, (path, status)
    status, ctype = stream_status(srv, with_token(srv, "/api/stream?after=0"))
    assert status == 200 and ctype.startswith("text/event-stream")
    events = json.loads(req(srv, with_token(srv, "/api/events"))[2])
    assert events["events"][0]["tool"] == "read_file"


def test_valid_token_in_the_authorization_header_grants_api(ui_env):
    srv, _ = ui_env
    assert req(srv, "/api/events", token=srv.token)[0] == 200
    assert req(srv, "/api/stats", token=srv.token)[0] == 200


def test_token_is_random_per_run_and_in_the_startup_url(ui_env, tmp_path):
    srv, store = ui_env
    other = make_server(Store(tmp_path / "other.db"), [tmp_path], port=0)
    try:
        assert srv.token != other.token and len(srv.token) >= 32
        assert srv.url == f"http://127.0.0.1:{srv.server_port}/?token={srv.token}"
        assert other.url != srv.url
    finally:
        other.server_close()


def test_token_is_never_written_to_the_database(ui_env):
    srv, store = ui_env
    req(srv, with_token(srv, "/api/events"))
    assert stream_status(srv, with_token(srv, "/api/stream?after=0"))[0] == 200
    assert srv.token.encode() not in store.path.read_bytes()
    for suffix in ("-wal", "-shm"):
        p = store.path.parent / (store.path.name + suffix)
        if p.exists():
            assert srv.token.encode() not in p.read_bytes()


def test_token_comparison_is_constant_time(ui_env, monkeypatch):
    import tripline.ui.server as server_mod
    srv, _ = ui_env
    calls = []
    real = hmac.compare_digest

    def spy(a, b):
        calls.append(1)
        return real(a, b)

    monkeypatch.setattr(server_mod.hmac, "compare_digest", spy)
    assert req(srv, "/api/events", token="not-the-token")[0] == 403
    assert req(srv, with_token(srv, "/api/events"))[0] == 200
    assert calls, "the token must be compared with hmac.compare_digest"


def test_existing_host_and_method_protections_still_apply_with_a_token(ui_env):
    srv, _ = ui_env
    p = srv.server_port
    for host in ("evil.test", f"127.0.0.1.evil.test:{p}"):
        assert req(srv, with_token(srv, "/api/events"), host=host)[0] == 403
        assert req(srv, with_token(srv, "/"), host=host)[0] == 403
    for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"):
        assert req(srv, with_token(srv, "/api/events"), method=method)[0] == 405, method


def test_the_served_page_carries_the_token_so_a_browser_works(ui_env):
    srv, _ = ui_env
    status, _, body = req(srv, with_token(srv, "/"))
    assert status == 200 and srv.token.encode() in body
    html = body.decode()
    assert 'name="tripline-token"' in html
    js = (STATIC / "app.js").read_text()
    assert 'meta[name="tripline-token"]' in js.replace(" ", "") or "tripline-token" in js
    assert "token=" in js                     # fetches and the EventSource append it
    assert "EventSource" in js


def test_stream_delivers_events_with_a_token(ui_env):
    srv, store = ui_env
    c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
    c.request("GET", with_token(srv, "/api/stream?after=0"))
    r = c.getresponse()
    assert r.status == 200 and r.headers["Content-Type"].startswith("text/event-stream")
    got = []
    while len(got) < 1:
        line = r.fp.readline().decode()
        if line.startswith("data: "):
            got.append(json.loads(line[6:]))
    c.close()
    assert got[0]["tool"] == "read_file"
    threading.Timer(0.3, lambda: store.add(Event("s2", "hook", "tool_call", tool="late"))).start()
    c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
    c.request("GET", with_token(srv, "/api/stream"))
    r = c.getresponse()
    assert r.status == 200
    c.close()


# --- review round 1: quoted values, URL userinfo, over-redaction, short flags ---

@pytest.mark.parametrize("text,secret", [
    ('token="short secret value"', "short secret value"),
    ("password='two words here'", "two words here"),
    (r'token="escaped \" quote value"', 'escaped \\" quote value'),
    ('token="unterminated secret to the end', "unterminated secret to the end"),
    ('TOKEN=abc"quotedsecret"', "quotedsecret"),
    ('run srv --password "two words"', "two words"),
    ('run srv --key "a b c d e"', "a b c d e"),
    ('note: token = "spaced out secret"', "spaced out secret"),
])
def test_quoted_secret_values_are_fully_masked(text, secret):
    out, hits = redact(text)
    assert secret not in json.dumps(out), (text, out)
    assert hits, (text, out)


def test_quoted_masking_keeps_the_quotes():
    out, _ = redact('token="short secret value"')
    assert out == 'token="[redacted:assignment]"', out
    out, _ = redact(["srv", "--password", "two words"])
    assert out == ["srv", "--password", "[redacted:flag]"], out


@pytest.mark.parametrize("url,user,secret", [
    ("https://alice:verysecretpass@host.test/a", "alice", "verysecretpass"),
    ("postgres://bob:hunter2pw@db.internal:5432/x", "bob", "hunter2pw"),
    ("amqp://guest:s3cret@mq.test/vhost", "guest", "s3cret"),
])
def test_url_userinfo_passwords_are_masked(url, user, secret):
    out, hits = redact({"dsn": url})
    assert secret not in json.dumps(out), (url, out)
    assert "url-password" in hits
    assert user in out["dsn"] and out["dsn"].endswith(url.split("://", 1)[1].split("@", 1)[1])


@pytest.mark.parametrize("url", [
    "https://host.test/a",               # no userinfo
    "https://host.test:8080/x",          # a port is not a password
    "https://alice@host.test/a",         # user only
    "ssh://git@host.test/repo",
])
def test_urls_without_userinfo_passwords_are_untouched(url):
    out, hits = redact({"url": url})
    assert out == {"url": url} and hits == [], (url, out, hits)


def test_identifier_shaped_fields_stay_readable_but_real_secrets_are_masked():
    keep = {"session_id": "session-123456", "max_tokens": "100", "token_count": "5",
            "auth_type": "bearer", "token_url": "https://x.test/t", "access_key_id": "AKIA-identifier"}
    out, hits = redact(keep)
    assert out == keep and hits == [], (out, hits)
    secret = {"session": "c00k1evalue", "session_token": "abc123def", "auth_token": "xyz987",
              "cookie": "sid=1", "access_token": "tok123", "bearer": "abc"}
    out, hits = redact(secret)
    assert all(v == "[redacted:named-field]" for v in out.values()), out
    assert "named-field" in hits


@pytest.mark.parametrize("argv,secret", [
    (["mysql", "-p", "hunter2"], "hunter2"),
    (["mysql", "-phunter2"], "hunter2"),
    (["sshpass", "-p", "secretpw99", "ssh", "h"], "secretpw99"),
    (["docker", "login", "-u", "bob", "-p", "keyvalue88"], "keyvalue88"),
    ("mysql -phunter2 --other x", "hunter2"),
    ("sshpass -p 'two words' ssh h", "two words"),
    ("docker login -u bob -p keyvalue88 r.test", "keyvalue88"),
])
def test_short_flag_passwords_are_masked(argv, secret):
    out, hits = redact(argv)
    assert secret not in json.dumps(out), (argv, out)
    assert hits, (argv, out)


@pytest.mark.parametrize("argv", [
    ["psql", "-p", "5432"],        # a port is not a password
    ["psql", "-p5432"],
    ["sort", "-k", "2,3"],
    ["mkdir", "-p", "src/x"],
    "mkdir -p src/x",
    "cp -p notes.txt backup.txt",
    "find . -name x -print",
    "docker run -p 8080:80 image",
    "pytest -p no:cacheprovider",
    "gcc -pthread main.c",
])
def test_short_flag_non_secrets_stay_readable(argv):
    out, hits = redact(argv)
    assert out == argv and hits == [], (argv, out, hits)


def _main_redact():
    """main's redact(), loaded from git, to compare masking coverage."""
    import importlib.util
    import subprocess
    import tempfile
    root = Path(__file__).resolve().parent.parent
    for ref in ("origin/main", "main"):
        try:
            src = subprocess.run(["git", "show", f"{ref}:src/tripline/live/redact.py"],
                                 capture_output=True, check=True, text=True, cwd=root).stdout
        except Exception:
            continue
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "main_redact.py"
            p.write_text(src)
            spec = importlib.util.spec_from_file_location("main_redact", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod.redact
    return None


# main's secret cases (test_live_contract.py + the security review): everything main masked
# must still be masked. Identifier-shaped names (token_count, session_id, ...) are readable
# on purpose now - that is the over-redaction fix, not a coverage loss.
MAIN_SECRET_CASES = [
    ({"a": "export API_KEY=abcdefgh12345678 done"}, "abcdefgh12345678"),
    ({"password": "hunter2hunter2"}, "hunter2hunter2"),
    ({"b": ["ghp_" + "x" * 36]}, "ghp_"),
    ({"detail": {"args": {"api_key": "sk-" + "a" * 30}}}, "sk-aaa"),
    ({"s": "token=ABCDEFGHIJ123456"}, "ABCDEFGHIJ123456"),
    ({"s": "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----"}, "MIIEow"),
    ({"s": "AKIAIOSFODNN7EXAMPLE"}, "AKIAIOSFODNN7EXAMPLE"),
    ({"s": "xoxb-1234567890-abcdefghijkl"}, "xoxb-"),
    ({"s": "AIza" + "x" * 35}, "AIza"),
    ({"s": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"}, "dozjgNry"),
    ({"s": "Authorization: Bearer abcdef1234567890xyz"}, "abcdef1234567890xyz"),
    ({"secret": "abcdefgh"}, "abcdefgh"),
    ({"passwd": "abcdefgh"}, "abcdefgh"),
    ({"authorization": "abcdefgh12"}, "abcdefgh12"),
    ({"credential": "abcdefgh99"}, "abcdefgh99"),
    ({"access_token": "abcdefgh77"}, "abcdefgh77"),
    ({"api_key": "abcdefgh88"}, "abcdefgh88"),
    ({"note": "SECRET=supersecretvalue"}, "supersecretvalue"),
    ({"note": "PASSWORD=hunter2hunter2"}, "hunter2hunter2"),
]


def test_nothing_main_redacted_is_now_left_visible():
    old = _main_redact()
    if old is None:
        pytest.skip("no git ref for main in this checkout")
    for value, secret in MAIN_SECRET_CASES:
        old_out, old_hits = old(value)
        assert secret not in json.dumps(old_out, default=str), ("main no longer masks?", value)
        new_out, new_hits = redact(value)
        assert secret not in json.dumps(new_out, default=str), (value, new_out)
        assert new_hits, (value, new_out)


def _hostile_round1(n: int) -> str:
    unit = ('token="unterminated ' + "a b c " * 20 + '" '
            "https://user:passw0rd@host.test/x " * 5 +
            "'" * 40 + ' "' * 40 +
            "--flag \"quoted value here\" " +
            "email a:b@c.test d:e@f.test " +
            "x" * 200 + " ")
    return (unit * (n // len(unit) + 1))[:n]


def test_redaction_stays_linear_on_round1_hostile_input():
    small, big = _hostile_round1(128_000), _hostile_round1(1_024_000)
    t0 = time.perf_counter()
    redact({"x": small})
    t_small = time.perf_counter() - t0
    t0 = time.perf_counter()
    redact({"x": big})
    t_big = time.perf_counter() - t0
    assert t_big < 3.0, f"1 MB of hostile input took {t_big:.2f}s"
    assert t_big < 12 * t_small + 1.0, f"not linear: {t_small:.3f}s for 128 KB vs {t_big:.3f}s for 1 MB"


# --- review round 2: a secret value that itself contains "=" ------------------


@pytest.mark.parametrize("text, secret", [
    ("password=x=y", "x=y"), ("export PASSWORD=ab=cd=ef", "ab=cd=ef"), ("--password=x=y", "x=y"),
    ("db_password: ab=cd", "ab=cd"), ("TOKEN=abc==", "abc=="), ("https://h.test/?a=1&password=x=y", "x=y"),
    ("note: password=q=r", "q=r"),
])
def test_secret_values_containing_equals_are_masked_whole(text, secret):
    out, hits = redact(text)
    assert hits and secret not in out and "[redacted:" in out


@pytest.mark.parametrize("text", ["session_id=a=b", "filter=name=bob", "max_tokens=a=1"])
def test_ordinary_values_containing_equals_stay_readable(text):
    assert redact(text) == (text, [])


@pytest.mark.parametrize("unit", ["pass:", "token:", "password=", "key: "])
def test_repeated_secret_names_without_values_stay_linear(unit):
    """Every position is a candidate name; the '=' value pattern must not scan to the end each time."""
    t0 = time.perf_counter()
    redact({"x": unit * (500_000 // len(unit))})
    took = time.perf_counter() - t0
    assert took < 3.0, f"{unit!r}: {took:.2f}s"
