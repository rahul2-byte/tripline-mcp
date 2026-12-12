from pathlib import Path

from tripline.recorder.run import normalize
from tripline.recorder.strace_parse import parse_strace, unescape
from tripline.schema import Event

FIX = Path(__file__).parent / "fixtures" / "strace"


def _syn():
    return parse_strace((FIX / "synthetic.log").read_text())


def test_real_head_parses():
    evs = parse_strace((FIX / "real_head.log").read_text())
    assert evs[0].kind == "exec" and evs[0].attrs["path"] == "/opt/srv/bin/mcp-server-time"
    assert evs[0].attrs["argv"] == ["/opt/srv/bin/mcp-server-time"] and evs[0].attrs["ok"]
    opens = [e for e in evs if e.kind == "file_open"]
    assert opens and all(e.attrs["path"].startswith("/") for e in opens)
    assert any(not e.attrs["ok"] for e in opens) and any(e.attrs["ok"] for e in opens)


def test_exec_argv_escapes_and_failure():
    evs = _syn()
    assert evs[0].attrs["argv"] == ["env", 'a"b', "café\n"]
    assert evs[1].attrs["ok"] is False and evs[1].attrs["errno"] == "ENOENT"
    assert "errno" not in evs[0].attrs


def test_open_modes_and_paths():
    by_path = {e.attrs["path"]: e.attrs for e in _syn() if e.kind == "file_open"}
    assert by_path["/work/rel/file.txt"]["mode"] == "w"        # relative, O_CREAT|O_TRUNC
    assert by_path["/etc/hosts"]["mode"] == "r"                # relative to dirfd
    assert by_path["/tmp/a b"]["mode"] == "rw"
    assert by_path["/tmp/c"]["mode"] == "w"                    # creat
    assert by_path["/a/éA\"q"]["errno"] == "ENOENT"
    assert by_path["/a/éA\"q"]["ok"] is False                   # escapes + failed open kept


def test_unfinished_resumed_and_connects():
    evs = _syn()
    assert any(e.kind == "file_open" and e.attrs["path"] == "/etc/split" and e.attrs["ok"] for e in evs)
    conns = [e.attrs for e in evs if e.kind == "connect"]
    assert {"ip": "93.184.216.34", "port": 443, "family": "inet", "errno": "ENETUNREACH"} in conns       # failed connect kept
    assert {"ip": "2606:2800::1", "port": 80, "family": "inet6", "errno": "ENETUNREACH"} in conns
    assert {"family": "unix", "path": "/dev/log"} in conns
    assert {"family": "unix", "path": "@abstract"} in conns
    assert len(conns) == 4                                                         # netlink skipped


def test_unescape():
    assert unescape(r"a\tb\x41\101\\") == "a\tbAA\\"


def test_normalize_drops_recorder_paths_and_proc_pid():
    evs = [Event("file_open", "strace", {"path": p, "mode": "r", "ok": True})
           for p in ("/trace/env.jsonl", "/tripline-shims/sitecustomize.py", "/proc/77/status", "/etc/x")]
    assert [e.attrs["path"] for e in normalize(evs)] == ["/proc/self/status", "/etc/x"]
