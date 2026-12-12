"""TRIP-14: record() must never delete a directory it did not create (--out safety).

record() is driven with fakes (no Docker): the out-dir rules are decided before any
Docker work starts, so these tests need no daemon.
"""
import errno
import errno
import fcntl
import json
import os
import signal
import stat
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from tripline.recorder import run as run_mod
from tripline.recorder.run import UnsafeOutDirError, prepare_out_dir, record
from tripline.schema import ServerSpec, Trace, WorkloadResult

SERVER, VERSION = "mcp-server-time", "2026.12.5"


class FakeSidecar:
    def __init__(self, run_dir, mode="observe", allow_hosts=None, canaries=None, forward=False,
                 run_id=None):
        self.run_dir = Path(run_dir)
        self.network = "tripline-fake-net"
        self.container = "tripline-sidecar-fake"
        self.ip = "10.99.0.2"
        self.events_path = self.run_dir / "net.jsonl"

    def __enter__(self):
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.events_path.touch()
        return self

    def __exit__(self, *exc):
        return False

    @property
    def env(self):
        return {}


def _fake_workload(result=None, exc=None):
    def fake(cmd, wl, env=None, call_timeout=20.0, stderr_path=None):
        if stderr_path is not None:
            Path(stderr_path).write_text("")
        if exc is not None:
            raise exc
        return result or WorkloadResult(name=wl["name"], calls=[{"tool": "t", "args": {}, "ok": True}])
    return fake


@pytest.fixture
def no_docker(monkeypatch, tmp_path):
    """Make record() run end to end without Docker; returns a dict to steer failures."""
    state = {"ensure_image_called": False}
    wl = tmp_path / "w.yaml"
    wl.write_text("name: w\ncalls:\n  - tool: t\n    args: {}\n")

    def fake_ensure_image(name, version, log=None):
        state["ensure_image_called"] = True
        return "sha256:fake"

    monkeypatch.setattr(run_mod, "ensure_image", fake_ensure_image)
    monkeypatch.setattr(run_mod, "run_workload", _fake_workload())
    monkeypatch.setattr(run_mod, "tool_versions", lambda image: {"docker": "27.0", "strace": "strace -- version 6"})
    monkeypatch.setattr(run_mod, "Sidecar", FakeSidecar)
    state["workload"] = wl
    return state


def _record(out_dir, state, **kw):
    return record(SERVER, VERSION, mode="observe", workload_path=state["workload"],
                  out_dir=out_dir, seed=0, **kw)


def test_refuses_nonempty_unmarked_dir(no_docker, tmp_path):
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "important.txt").write_text("important")
    (victim / "notes.md").write_text("notes")
    with pytest.raises(ValueError) as ei:
        _record(victim, no_docker)
    assert str(victim) in str(ei.value)
    # nothing was changed, and no Docker work started
    assert (victim / "important.txt").read_text() == "important"
    assert (victim / "notes.md").read_text() == "notes"
    assert not (victim / ".tripline-run").exists()
    assert no_docker["ensure_image_called"] is False


def test_refuses_out_that_is_a_file(no_docker, tmp_path):
    f = tmp_path / "afile"
    f.write_text("x")
    with pytest.raises(ValueError) as ei:
        _record(f, no_docker)
    assert str(f) in str(ei.value)
    assert f.read_text() == "x"
    assert no_docker["ensure_image_called"] is False


def test_refuses_checkout_dir_dot(no_docker, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "checkout.py").write_text("code")
    with pytest.raises(ValueError):
        _record(".", no_docker)
    assert (tmp_path / "checkout.py").read_text() == "code"


def test_empty_existing_dir_is_fine_and_gets_marker(no_docker, tmp_path):
    out = tmp_path / "run"
    out.mkdir()
    trace, ret = _record(out, no_docker)
    assert ret == out.resolve()
    assert (out / ".tripline-run").exists()          # marker written by record()
    assert (out / "trace.json").exists()
    assert (out / "strace.log").exists()
    assert (out / "server").is_dir() and (out / "net").is_dir()
    Trace.load(str(out / "trace.json"))              # valid trace
    assert trace.meta["interrupted"] is not True if "interrupted" in trace.meta else True
    # no staging leftovers
    assert not [p for p in out.iterdir() if p.name.startswith(".tripline-stage")]


def test_rerun_preserves_user_files_and_replaces_artifacts(no_docker, tmp_path):
    out = tmp_path / "run"
    _record(out, no_docker)
    (out / "notes.txt").write_text("user data")
    first = json.loads((out / "trace.json").read_text())
    _record(out, no_docker)                           # rerun into the same dir
    assert (out / "notes.txt").read_text() == "user data"
    assert (out / ".tripline-run").exists()
    second = json.loads((out / "trace.json").read_text())
    assert second["server"]["name"] == first["server"]["name"]
    assert not [p for p in out.iterdir() if p.name.startswith(".tripline-stage")]


def test_failed_rerun_preserves_earlier_good_run(no_docker, tmp_path, monkeypatch):
    out = tmp_path / "run"
    _record(out, no_docker)
    (out / "notes.txt").write_text("user data")
    good = (out / "trace.json").read_text()
    monkeypatch.setattr(run_mod, "run_workload", _fake_workload(exc=RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        _record(out, no_docker)
    assert (out / "trace.json").read_text() == good          # good run intact
    assert (out / "notes.txt").read_text() == "user data"
    assert not [p for p in out.iterdir() if p.name.startswith(".tripline-stage")]


def test_symlinks_never_cause_deletion_outside_the_run_dir(no_docker, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "precious.txt").write_text("precious")
    out = tmp_path / "run"
    _record(out, no_docker)
    # a symlink where an artifact is expected must be unlinked, not followed
    (out / "server").rmdir()
    (out / "server").symlink_to(outside)
    # and a symlink inside an artifact dir must not be followed by rmtree either
    (out / "net" / "link").symlink_to(outside)
    _record(out, no_docker)
    assert (outside / "precious.txt").read_text() == "precious"
    assert (out / "server").is_dir() and not (out / "server").is_symlink()
    assert not (out / "net" / "link").is_symlink()


def _real_trace_json() -> str:
    """A full, loadable Tripline trace as Trace.dump writes it (legacy run dir)."""
    t = Trace(server=ServerSpec(name=SERVER, version=VERSION, image="sha256:fake", command=["x"]),
              mode="observe", seed=0,
              events=[], workload=WorkloadResult(name="w", calls=[]),
              meta={"timings": {"wall_s": 1.0}})
    import io
    buf = io.StringIO()
    json.dump(t.to_dict(), buf)
    return buf.getvalue()


def _make_legacy_dir(out: Path) -> None:
    (out / "server").mkdir(parents=True)
    (out / "server" / "env.jsonl").write_text("")
    (out / "net").mkdir()
    (out / "net" / "net.jsonl").write_text("")
    (out / "strace.log").write_text("old")
    (out / "trace.json").write_text(_real_trace_json())


def test_legacy_artifact_only_dir_is_accepted(no_docker, tmp_path):
    """bench --force reuses _work/runs/<case> dirs created before markers existed."""
    out = tmp_path / "case"
    _make_legacy_dir(out)
    _record(out, no_docker)                           # must not refuse
    assert (out / ".tripline-run").exists()
    assert json.loads((out / "trace.json").read_text())["server"]["name"] == SERVER


def test_markerless_dir_with_only_server_tree_refused(no_docker, tmp_path):
    """server/ is an artifact name, but a server tree inside it is user data."""
    victim = tmp_path / "victim"
    (victim / "server").mkdir(parents=True)
    (victim / "server" / "main.go").write_text("package main")
    with pytest.raises(ValueError) as ei:
        _record(victim, no_docker)
    assert str(victim) in str(ei.value)
    assert (victim / "server" / "main.go").read_text() == "package main"
    assert no_docker["ensure_image_called"] is False


def test_markerless_dir_with_artifact_names_but_no_trace_refused(no_docker, tmp_path):
    victim = tmp_path / "v"
    (victim / "net").mkdir(parents=True)
    (victim / "rules.txt").write_text("x")
    with pytest.raises(ValueError) as ei:
        _record(victim, no_docker)
    assert str(victim) in str(ei.value)
    assert (victim / "rules.txt").read_text() == "x"


@pytest.mark.parametrize("bad", ["{}", "not json", "[]", '{"trace_version": 1}'])
def test_markerless_dir_with_invalid_trace_json_refused(no_docker, tmp_path, bad):
    victim = tmp_path / "v"
    victim.mkdir()
    (victim / "trace.json").write_text(bad)
    with pytest.raises(ValueError):
        _record(victim, no_docker)
    assert (victim / "trace.json").read_text() == bad


def test_dot_tripline_names_alone_do_not_authorize_deletion(no_docker, tmp_path):
    """`.tripline-*` scratch names alone never make artifact entries deletable: a dir with
    scratch entries AND an artifact name (no marker, no valid trace) is still refused."""
    victim = tmp_path / "v"
    junk = victim / ".tripline-interrupted-20260101T000000Z-1"
    junk.mkdir(parents=True)
    (junk / "junk").write_text("j")
    (victim / "server").mkdir()
    (victim / "server" / "main.go").write_text("package main")
    with pytest.raises(ValueError) as ei:
        _record(victim, no_docker)
    assert str(victim) in str(ei.value)
    assert (junk / "junk").read_text() == "j"
    assert (victim / "server" / "main.go").read_text() == "package main"


def test_dangling_out_symlink_refused(no_docker, tmp_path):
    link = tmp_path / "runlink"
    target = tmp_path / "nope" / "deep"
    link.symlink_to(target)
    with pytest.raises(ValueError) as ei:
        record(SERVER, VERSION, mode="observe", workload_path=no_docker["workload"],
               out_dir=link, seed=0)
    assert "runlink" in str(ei.value)
    assert not target.exists()          # nothing was created through the dangling link
    assert not link.exists() or link.is_symlink()


# --- all-or-nothing commit (review items 2+3) -------------------------------------

def test_commit_rolls_back_when_a_rename_fails(no_docker, tmp_path, monkeypatch):
    out = tmp_path / "run"
    _record(out, no_docker)
    old_trace = (out / "trace.json").read_text()
    (out / "notes.txt").write_text("keep")
    real_rename = os.rename

    def flaky_rename(src, dst):
        # fail the first rename that moves a NEW artifact out of the staging dir
        if str(src).startswith(str(out / ".tripline-stage-")):
            raise OSError("simulated failure mid-swap")
        return real_rename(src, dst)

    monkeypatch.setattr(run_mod.os, "rename", flaky_rename)
    with pytest.raises(OSError):
        _record(out, no_docker)
    # rolled back: the earlier good run is fully intact, no scratch dirs left
    assert (out / "trace.json").read_text() == old_trace
    assert (out / "notes.txt").read_text() == "keep"
    assert (out / "server").is_dir()
    assert not list(out.glob(".tripline-old-*"))
    assert not list(out.glob(".tripline-stage-*"))


def test_hostile_mode_000_artifacts_are_replaced_and_removed(no_docker, tmp_path):
    """The server runs as our uid and can chmod its output dir to mode 000."""
    out = tmp_path / "run"
    _record(out, no_docker)
    srv = out / "server"
    (srv / "locked.bin").write_text("x")
    os.chmod(srv / "locked.bin", 0o000)
    (srv / "sub").mkdir()
    (srv / "sub" / "deep.bin").write_text("y")
    os.chmod(srv / "sub", 0o000)
    os.chmod(srv, 0o000)
    _record(out, no_docker)  # must succeed: old dir moved aside and deleted, new committed
    assert (out / "server").is_dir() and not (out / "server").is_symlink()
    assert stat.S_IMODE(os.stat(out / "server").st_mode) & 0o700 == 0o700
    assert not list(out.glob(".tripline-old-*"))
    assert not list(out.glob(".tripline-stage-*"))


def test_failed_run_removes_mode_000_stage(no_docker, tmp_path, monkeypatch):
    out = tmp_path / "run"
    _record(out, no_docker)
    good = (out / "trace.json").read_text()

    def hostile_workload(cmd, wl, env=None, call_timeout=20.0, stderr_path=None):
        Path(stderr_path).write_text("")
        srv = Path(stderr_path).parent / "server"   # the staged server dir
        (srv / "x").write_text("x")
        os.chmod(srv / "x", 0o000)
        os.chmod(srv, 0o000)
        raise RuntimeError("boom")

    monkeypatch.setattr(run_mod, "run_workload", hostile_workload)
    with pytest.raises(RuntimeError):
        _record(out, no_docker)
    assert (out / "trace.json").read_text() == good          # good run intact
    assert not list(out.glob(".tripline-stage-*"))           # permission-robust removal
    assert not list(out.glob(".tripline-old-*"))


# --- council item 1: exclusive lock on one --out ----------------------------------

def _blocking_workload_factory(in_run: threading.Event, release: threading.Event, first: dict):
    def fw(cmd, wl, env=None, call_timeout=20.0, stderr_path=None):
        Path(stderr_path).write_text("")
        if first["n"] == 0:
            first["n"] = 1
            in_run.set()
            release.wait(30)
        return WorkloadResult(name=wl["name"], calls=[{"tool": "t", "args": {}, "ok": True}])
    return fw


def test_two_threads_same_out_second_refused(no_docker, tmp_path, monkeypatch):
    out = tmp_path / "shared"
    in_run, release, first = threading.Event(), threading.Event(), {"n": 0}
    monkeypatch.setattr(run_mod, "run_workload", _blocking_workload_factory(in_run, release, first))
    holder = {}

    def run_a():
        try:
            record(SERVER, VERSION, mode="observe", workload_path=no_docker["workload"],
                   out_dir=out, seed=0)
            holder["a"] = "ok"
        except BaseException as e:
            holder["a"] = f"{type(e).__name__}: {e}"

    t = threading.Thread(target=run_a)
    t.start()
    assert in_run.wait(10)          # A holds the run
    with pytest.raises(ValueError) as ei:
        record(SERVER, VERSION, mode="observe", workload_path=no_docker["workload"],
               out_dir=out, seed=0)
    assert str(out) in str(ei.value)
    assert "another Tripline run" in str(ei.value)
    release.set()
    t.join()
    assert holder["a"] == "ok"
    assert (out / "trace.json").exists()


def test_two_processes_same_out_second_refused(no_docker, tmp_path):
    out = tmp_path / "shared"
    out.mkdir()
    holder = subprocess.Popen(
        [sys.executable, "-c",
         "import fcntl, os, sys, time\n"
         "fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)\n"
         "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
         "print('LOCKED', flush=True)\n"
         "time.sleep(30)\n", str(out)],
        stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "LOCKED"
        with pytest.raises(ValueError) as ei:
            record(SERVER, VERSION, mode="observe", workload_path=no_docker["workload"],
                   out_dir=out, seed=0)
        assert str(out) in str(ei.value)
        assert "another Tripline run" in str(ei.value)
    finally:
        holder.kill()
        holder.wait()


# --- council item 2: marker/legacy validation --------------------------------------

def _write_marker(out: Path, artifacts, tool="tripline", fmt=1, raw=None):
    if raw is not None:
        (out / ".tripline-run").write_text(raw)
        return
    (out / ".tripline-run").write_text(json.dumps(
        {"tool": tool, "format": fmt, "artifacts": artifacts, "pid": 1, "created": "x"}))


def test_forged_garbage_marker_refused(no_docker, tmp_path):
    victim = tmp_path / "v"
    victim.mkdir()
    (victim / ".tripline-run").write_text("garbage")
    (victim / "server").mkdir()
    (victim / "server" / "main.go").write_text("package main")
    (victim / "trace.json").write_text("sentinel")
    with pytest.raises(ValueError) as ei:
        _record(victim, no_docker)
    assert str(victim) in str(ei.value)
    assert (victim / "server" / "main.go").read_text() == "package main"
    assert (victim / "trace.json").read_text() == "sentinel"
    assert no_docker["ensure_image_called"] is False


def test_marker_symlink_refused(no_docker, tmp_path):
    victim = tmp_path / "v"
    victim.mkdir()
    (victim / "real-marker").write_text("{}")
    (victim / ".tripline-run").symlink_to(victim / "real-marker")
    (victim / "server").mkdir()
    (victim / "server" / "main.go").write_text("package main")
    with pytest.raises(ValueError):
        _record(victim, no_docker)
    assert (victim / "server" / "main.go").exists()


def test_marker_as_directory_refused(no_docker, tmp_path):
    victim = tmp_path / "v"
    (victim / ".tripline-run").mkdir(parents=True)
    (victim / "server").mkdir()
    (victim / "server" / "main.go").write_text("x")
    with pytest.raises(ValueError):
        _record(victim, no_docker)
    assert (victim / "server" / "main.go").exists()


def test_valid_marker_with_unlisted_artifact_refused(no_docker, tmp_path):
    """An existing artifact name not listed in a valid marker means refuse."""
    out = tmp_path / "run"
    _make_legacy_dir(out)
    _write_marker(out, artifacts=["trace.json"])     # server/ not listed
    (out / "server" / "main.go").write_text("package main")
    with pytest.raises(ValueError) as ei:
        _record(out, no_docker)
    assert str(out) in str(ei.value)
    assert (out / "server" / "main.go").read_text() == "package main"


def test_valid_marker_listing_artifacts_accepted(no_docker, tmp_path):
    out = tmp_path / "run"
    _make_legacy_dir(out)
    _write_marker(out, artifacts=["net", "server", "strace.log", "trace.json"])
    _record(out, no_docker)                          # listed artifacts may be replaced
    assert (out / "trace.json").exists()
    m = json.loads((out / ".tripline-run").read_text())
    assert m["tool"] == "tripline" and m["format"] == 1
    assert set(m["artifacts"]) >= {"server", "net", "strace.log", "trace.json"}


@pytest.mark.parametrize("bad_trace", [
    '{"trace_version": 1, "server": {"name": "s", "version": "v", "image": "i", "command": []}}',  # two-key-ish
    '{"trace_version": 1}',
    _real_trace_json().replace('"seed": 0', '"seed": "x"'),
])
def test_legacy_dir_needs_full_trace(no_docker, tmp_path, bad_trace):
    victim = tmp_path / "v"
    _make_legacy_dir(victim)
    (victim / "trace.json").write_text(bad_trace)
    (victim / "net" / "notes.txt").write_text("user notes")
    with pytest.raises(ValueError):
        _record(victim, no_docker)
    assert (victim / "net" / "notes.txt").read_text() == "user notes"


def test_legacy_dir_bad_artifact_shape_refused(no_docker, tmp_path):
    victim = tmp_path / "v"
    _make_legacy_dir(victim)
    (victim / "server" / "notes.txt").write_text("user notes")   # server/ must hold only env.jsonl
    with pytest.raises(ValueError):
        _record(victim, no_docker)
    assert (victim / "server" / "notes.txt").read_text() == "user notes"


# --- council item 3: marker only when something of ours exists --------------------

def test_failed_run_leaves_user_empty_dir_unmarked(no_docker, tmp_path):
    out = tmp_path / "user-dir"
    out.mkdir()                                       # pre-existing, empty, user-owned
    with pytest.raises(Exception):
        record(SERVER, VERSION, mode="observe", workload_path="/nonexistent.yaml",
               out_dir=out, seed=0)
    assert not (out / ".tripline-run").exists()       # unmarked
    assert list(out.iterdir()) == []                 # untouched
    assert out.exists()                              # not removed (we did not create it)


def test_failed_run_removes_dir_it_created(no_docker, tmp_path):
    out = tmp_path / "fresh"                          # does not exist yet
    with pytest.raises(Exception):
        record(SERVER, VERSION, mode="observe", workload_path="/nonexistent.yaml",
               out_dir=out, seed=0)
    assert not out.exists()                           # created by us, removed again
    assert not (out / ".tripline-run").exists()


def test_scratch_only_dir_is_usable_and_scratch_kept(no_docker, tmp_path):
    """A dir left holding only .tripline-* entries (e.g. after SIGKILL) stays usable;
    the scratch entries are not deleted."""
    out = tmp_path / "run"
    scratch = out / ".tripline-stage-999-deadbeef"
    scratch.mkdir(parents=True)
    (scratch / "env.jsonl").write_text("old server output")
    _record(out, no_docker)
    assert (out / "trace.json").exists()
    assert (scratch / "env.jsonl").read_text() == "old server output"   # kept
    assert (out / ".tripline-run").exists()


# --- council missing test: failed restore keeps the old dir --------------------------

def test_rollback_keeps_old_dir_when_a_restore_rename_fails(no_docker, tmp_path, monkeypatch):
    out = tmp_path / "run"
    _record(out, no_docker)
    old_trace = (out / "trace.json").read_text()
    real_rename = os.rename
    state = {"failed_new": False, "failed_restore": False}

    def flaky_rename(src, dst):
        s, d = str(src), str(dst)
        if s.startswith(str(out / ".tripline-stage-")) and not state["failed_new"]:
            state["failed_new"] = True
            raise OSError("fail new-artifact move")
        if ".tripline-old-" in s and d == str(out / "server") and not state["failed_restore"]:
            state["failed_restore"] = True
            raise OSError("fail restore of server")
        return real_rename(src, dst)

    monkeypatch.setattr(run_mod.os, "rename", flaky_rename)
    with pytest.raises(OSError):
        _record(out, no_docker)
    assert state == {"failed_new": True, "failed_restore": True}
    # the earlier good run is not lost: trace.json restored, server/ preserved in the old dir
    assert (out / "trace.json").read_text() == old_trace
    old_dirs = list(out.glob(".tripline-old-*"))
    assert old_dirs and (old_dirs[0] / "server").is_dir()


def test_flock_unsupported_is_not_reported_as_busy(tmp_path, monkeypatch):
    def nolock(fd, op):
        raise OSError(errno.ENOLCK, "No locks available")
    monkeypatch.setattr(run_mod.fcntl, "flock", nolock)
    with pytest.raises(UnsafeOutDirError, match="cannot lock") as ei:
        prepare_out_dir(tmp_path / "o")
    assert "currently using" not in str(ei.value)
