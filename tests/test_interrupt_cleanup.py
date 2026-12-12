"""TRIP-16: cleanup at every Sidecar startup failure point, the flag window, concurrent
runs, and record()-level interrupt handling (partial trace, sweep, signal handlers).

All mocked — no Docker needed except where marked.
"""
import json
import os
import signal
import subprocess
import threading
from pathlib import Path

import pytest

from tripline import net as net_mod
from tripline import recorder
from tripline.recorder import run as run_mod
from tripline.net import Sidecar, SidecarError
from tripline.recorder.run import record
from tripline.schema import Trace, WorkloadResult


def _cp(args, rc=0, out="", err=""):
    return subprocess.CompletedProcess(list(args), rc, out, err)


class FakeDocker:
    """Stands in for net._docker: records calls, tracks created resources, can fail at a
    chosen step or raise KeyboardInterrupt right after a resource was created daemon-side
    (the signal-in-the-window case)."""

    def __init__(self, fail_at=None, window_ki_at=None):
        self.calls = []
        self.created_nets = set()
        self.created_ctrs = set()
        self.fail_at = fail_at
        self.window_ki_at = window_ki_at

    def __call__(self, *args, check=True, timeout=120):
        a = list(args)
        self.calls.append(a)
        step = None
        if a[:2] == ["network", "create"]:
            step = "netcreate"
        elif a[:1] == ["create"]:
            step = "create"
        elif a[:2] == ["network", "connect"]:
            step = "connect"
        elif a[:1] == ["start"]:
            step = "start"
        elif a[:1] == ["logs"]:
            step = "logs"
        elif a[:1] == ["inspect"]:
            step = "inspect"
        if self.window_ki_at is not None and step == self.window_ki_at:
            if step == "netcreate":
                self.created_nets.add(a[-1])
            elif step == "create":
                self.created_ctrs.add(a[a.index("--name") + 1])
            raise KeyboardInterrupt  # signal landed between daemon create and flag set
        if self.fail_at is not None and step == self.fail_at:
            if check:
                raise SidecarError(f"fake failure at {step}")
            return _cp(a, 1, "", f"fake failure at {step}")
        if step == "netcreate":
            self.created_nets.add(a[-1])
            return _cp(a, 0, a[-1] + "\n")
        if step == "create":
            self.created_ctrs.add(a[a.index("--name") + 1])
            return _cp(a, 0, "ctrid\n")
        if step == "logs":
            return _cp(a, 0, "tripline-sidecar ready\n" if self.fail_at != "ready" else "")
        if step == "inspect":
            return _cp(a, 0, "false\n" if self.fail_at == "ready" else "true\n")
        return _cp(a, 0, "")

    def rm_calls(self):
        return [c for c in self.calls if c[:2] in (["rm", "-f"], ["network", "rm"])]


@pytest.fixture
def fake_net(monkeypatch, tmp_path):
    monkeypatch.setattr(net_mod, "ensure_image", lambda: "tripline/sidecar:fake")
    state = {"fake": None}

    def install(fake):
        monkeypatch.setattr(net_mod, "_docker", fake)
        state["fake"] = fake
        return fake

    return install


def _enter(sc):
    with pytest.raises((SidecarError, KeyboardInterrupt)):
        sc.__enter__()


def _assert_cleaned(fake, sc):
    rms = fake.rm_calls()
    assert ["rm", "-f", sc.container] in rms, f"container not removed: {rms}"
    assert ["network", "rm", sc.network] in rms, f"network not removed: {rms}"


def test_labels_on_network_and_container(fake_net, tmp_path):
    from tripline.cleanup import base_labels
    fake = fake_net(FakeDocker())
    with Sidecar(tmp_path / "run", run_id="rid123") as sc:
        pass
    net_create = next(c for c in fake.calls if c[:2] == ["network", "create"])
    ctr_create = next(c for c in fake.calls if c[:1] == ["create"])
    expected = base_labels() + ["tripline.run=rid123"]
    for call in (net_create, ctr_create):
        labels = [call[i + 1] for i, a in enumerate(call) if a == "--label"]
        assert labels == expected
    _assert_cleaned(fake, sc)


@pytest.mark.parametrize("fail_at", ["netcreate", "create", "connect", "start", "ready"])
def test_cleanup_at_every_startup_failure_point(fake_net, tmp_path, fail_at):
    fake = fake_net(FakeDocker(fail_at=fail_at))
    sc = Sidecar(tmp_path / "run", run_id="rid", forward=True)
    _enter(sc)
    _assert_cleaned(fake, sc)


@pytest.mark.parametrize("window_ki_at", ["netcreate", "create"])
def test_cleanup_when_signal_lands_in_the_flag_window(fake_net, tmp_path, window_ki_at):
    """docker network create / docker create already created the resource when the signal
    interrupts the call before the bookkeeping flag is set: it must still be removed."""
    fake = fake_net(FakeDocker(window_ki_at=window_ki_at))
    sc = Sidecar(tmp_path / "run", run_id="rid")
    _enter(sc)
    assert sc.network in fake.created_nets or sc.container in fake.created_ctrs
    _assert_cleaned(fake, sc)


def test_concurrent_sidecars_clean_only_their_own(fake_net, tmp_path):
    fake = fake_net(FakeDocker())
    sc1 = Sidecar(tmp_path / "a", run_id="run1")
    sc2 = Sidecar(tmp_path / "b", run_id="run2")
    sc1.__enter__()
    sc2.__enter__()
    sc1.__exit__(None, None, None)
    rms = [c[-1] for c in fake.rm_calls()]
    assert sc1.container in rms and sc1.network in rms
    assert sc2.container not in rms and sc2.network not in rms
    sc2.__exit__(None, None, None)
    rms = [c[-1] for c in fake.rm_calls()]
    assert sc2.container in rms and sc2.network in rms


# --- record()-level interrupt handling (mocked docker) ---------------------------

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


class SweepDocker:
    """Stands in for run._docker during the cleanup sweep; records calls."""

    def __init__(self, on_first_call=None):
        self.calls = []
        self.on_first_call = on_first_call

    def __call__(self, *args, timeout=60):
        a = list(args)
        self.calls.append(a)
        if self.on_first_call is not None:
            cb, self.on_first_call = self.on_first_call, None
            cb()
        if a[:2] == ["ps", "-a"]:
            return _cp(a, 0, "tripline-swept-ctr\n")
        if a[:2] == ["network", "ls"]:
            return _cp(a, 0, "tripline-swept-net\n")
        return _cp(a, 0, "")


@pytest.fixture
def no_docker(monkeypatch, tmp_path):
    state = {"workload": tmp_path / "w.yaml", "exc": None}
    state["workload"].write_text("name: w\ncalls:\n  - tool: t\n    args: {}\n")
    monkeypatch.setattr(run_mod, "ensure_image", lambda name, version, log=None: "sha256:fake")
    monkeypatch.setattr(run_mod, "tool_versions", lambda image: {"docker": "27", "strace": "v6"})
    monkeypatch.setattr(run_mod, "Sidecar", FakeSidecar)

    def fake_workload(cmd, wl, env=None, call_timeout=20.0, stderr_path=None):
        if stderr_path is not None:
            Path(stderr_path).write_text("")
        if state["exc"] is not None:
            raise state["exc"]
        return WorkloadResult(name=wl["name"], calls=[{"tool": "t", "args": {}, "ok": True}])

    monkeypatch.setattr(run_mod, "run_workload", fake_workload)
    return state


def _record(out_dir, state):
    return record(SERVER, VERSION, mode="observe", workload_path=state["workload"],
                  out_dir=out_dir, seed=0)


def test_keyboardinterrupt_writes_partial_trace_and_keeps_good_run(no_docker, tmp_path, monkeypatch):
    out = tmp_path / "run"
    _record(out, no_docker)
    good = (out / "trace.json").read_text()
    (out / "notes.txt").write_text("user data")

    sweep = SweepDocker()
    monkeypatch.setattr(run_mod, "_docker", sweep)
    no_docker["exc"] = KeyboardInterrupt("sigint")
    with pytest.raises(KeyboardInterrupt):
        _record(out, no_docker)

    # the earlier good run in `out` was not overwritten
    assert (out / "trace.json").read_text() == good
    assert (out / "notes.txt").read_text() == "user data"
    # partial output kept somewhere visible
    inter = sorted(out.glob(".tripline-interrupted-*"))
    assert len(inter) == 1
    t = Trace.load(str(inter[0] / "trace.json"))
    assert t.meta["interrupted"] is True
    assert t.server.name == SERVER
    # no staging leftovers; the run's containers/networks were swept by label
    assert not list(out.glob(".tripline-stage-*"))
    assert any(c[:3] == ["ps", "-a", "--filter"] and c[3].startswith("label=tripline.run=")
               for c in sweep.calls)
    assert any(c[:2] == ["rm", "-f"] for c in sweep.calls)
    assert any(c[:2] == ["network", "ls"] and "tripline.run=" in c[3] for c in sweep.calls)
    assert any(c[:2] == ["network", "rm"] for c in sweep.calls)


def test_interrupted_run_into_fresh_dir_has_no_trace_json_but_partial(no_docker, tmp_path, monkeypatch):
    out = tmp_path / "fresh"
    monkeypatch.setattr(run_mod, "_docker", SweepDocker())
    no_docker["exc"] = KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        _record(out, no_docker)
    assert not (out / "trace.json").exists()
    inter = list(out.glob(".tripline-interrupted-*"))
    assert len(inter) == 1
    assert Trace.load(str(inter[0] / "trace.json")).meta["interrupted"] is True
    # the same command must work again, keeping the partial output
    no_docker["exc"] = None
    _record(out, no_docker)
    assert (out / "trace.json").exists()
    assert inter[0].is_dir()


def test_marker_write_failure_does_not_fail_a_finished_run(no_docker, tmp_path, monkeypatch):
    def full(*a, **kw):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(run_mod, "_write_marker", full)
    out = tmp_path / "run"
    _record(out, no_docker)
    assert (out / "trace.json").exists()


def test_second_signal_during_cleanup_does_not_abandon_it(no_docker, tmp_path, monkeypatch):
    """A SIGINT arriving while the cleanup sweep runs must be ignored, not raised."""
    out = tmp_path / "run"
    sent = []

    def fire_second_signal():
        sent.append(1)
        os.kill(os.getpid(), signal.SIGINT)  # handler must ignore it (cleaning=True)

    sweep = SweepDocker(on_first_call=fire_second_signal)
    monkeypatch.setattr(run_mod, "_docker", sweep)
    no_docker["exc"] = KeyboardInterrupt
    old = signal.getsignal(signal.SIGINT)
    with pytest.raises(KeyboardInterrupt):
        _record(out, no_docker)
    assert sent == [1]
    # the sweep ran to completion: both the container and the network phase happened
    assert any(c[:2] == ["rm", "-f"] for c in sweep.calls)
    assert any(c[:2] == ["network", "rm"] for c in sweep.calls)
    # handlers were restored to what they were before record()
    assert signal.getsignal(signal.SIGINT) is old


def test_interrupted_run_with_policy_writes_partial_findings(no_docker, tmp_path, monkeypatch):
    from tripline.policy import synthesize
    out = tmp_path / "run"
    t, _ = _record(out, no_docker)
    pol = synthesize([t])
    monkeypatch.setattr(run_mod, "_docker", SweepDocker())
    no_docker["exc"] = KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        record(SERVER, VERSION, mode="nodefense", policy=pol,
               workload_path=no_docker["workload"], out_dir=out, seed=0)
    inter = list(out.glob(".tripline-interrupted-*"))
    assert len(inter) == 1
    assert (inter[0] / "findings.json").exists()
    assert Trace.load(str(inter[0] / "trace.json")).meta["interrupted"] is True


def test_handlers_not_installed_from_worker_thread():
    result = []
    t = threading.Thread(target=lambda: result.append(run_mod._install_signal_handlers()))
    t.start()
    t.join()
    assert result == [[]]


def test_restore_empty_handlers_does_not_clear_cleaning_flag():
    """A worker-thread record() calling _restore_signal_handlers([]) must not reset the
    global cleaning flag owned by the main-thread run that is mid-cleanup."""
    run_mod._sig_state["cleaning"] = True
    try:
        run_mod._restore_signal_handlers([])
        assert run_mod._sig_state["cleaning"] is True
    finally:
        run_mod._sig_state["cleaning"] = False


def test_worker_thread_record_does_not_clear_main_cleaning_flag(no_docker, tmp_path):
    import threading
    run_mod._sig_state["cleaning"] = True
    try:
        out_box = []
        t = threading.Thread(target=lambda: out_box.append(_record(tmp_path / "wrun", no_docker)))
        t.start()
        t.join()
        assert len(out_box) == 1
        assert run_mod._sig_state["cleaning"] is True
    finally:
        run_mod._sig_state["cleaning"] = False


def test_signal_during_commit_swap_is_deferred_and_swap_stays_atomic(no_docker, tmp_path, monkeypatch):
    """SIGINT arriving while _commit_stage swaps artifacts must be deferred until the swap
    finished; out then holds exactly one complete run (the new one), and KI is raised."""
    out = tmp_path / "run"
    _record(out, no_docker)
    real_rename = os.rename
    fired = []

    def rename_with_signal(src, dst):
        if ".tripline-old-" in str(dst) and not fired:
            fired.append(1)
            os.kill(os.getpid(), signal.SIGINT)   # lands inside the swap
        return real_rename(src, dst)

    monkeypatch.setattr(run_mod.os, "rename", rename_with_signal)
    monkeypatch.setattr(run_mod, "_docker", SweepDocker())
    with pytest.raises(KeyboardInterrupt):
        _record(out, no_docker)
    assert fired == [1]
    # swap completed atomically before the interrupt was delivered
    assert json.loads((out / "trace.json").read_text())["server"]["name"] == SERVER
    assert not list(out.glob(".tripline-old-*"))
    assert not list(out.glob(".tripline-stage-*"))
    assert not list(out.glob(".tripline-interrupted-*"))
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


def test_preserve_interrupted_never_raises(no_docker, tmp_path):
    out = tmp_path / "run"
    out.mkdir()
    missing = tmp_path / "missing"
    kw = dict(spec=None, mode="observe", seed=0, var=None, image_ref=None, network="none",
              sidecar=True, canaries={}, result=None, sc=None, launcher_path=None,
              server_dir=missing / "server", strace_log=missing / "strace.log",
              t0=0.0, policy=None, extra_event_files=None, log=None)
    # stage does not exist yet: no exception, no destination
    assert run_mod._preserve_interrupted(missing, out, **kw) is None
    # destination name collision (same second + pid): distinct suffixed destination
    stage = out / "stage"
    (stage / "server").mkdir(parents=True)
    kw["server_dir"] = stage / "server"
    kw["strace_log"] = stage / "strace.log"
    d1 = run_mod._preserve_interrupted(stage, out, **kw)
    (out / "stage").mkdir()
    (out / "stage" / "server").mkdir()
    d2 = run_mod._preserve_interrupted(out / "stage", out, **kw)
    assert d1 is not None and d2 is not None and d1 != d2
    assert d1.exists() and d2.exists()


def test_sigterm_handler_raises_keyboardinterrupt_and_cleanup_ignores_signals():
    with pytest.raises(KeyboardInterrupt):
        run_mod._signal_handler(signal.SIGTERM, None)
    run_mod._sig_state["cleaning"] = True
    try:
        assert run_mod._signal_handler(signal.SIGINT, None) is None  # ignored during cleanup
    finally:
        run_mod._sig_state["cleaning"] = False


def test_handlers_restored_after_successful_run(no_docker, tmp_path):
    old_int, old_term = signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)
    _record(tmp_path / "run", no_docker)
    assert signal.getsignal(signal.SIGINT) is old_int
    assert signal.getsignal(signal.SIGTERM) is old_term


# --- council PR #5 item 10: a failing docker call must not skip the rest of cleanup

class TimeoutDocker:
    """First `docker rm -f` times out; everything else succeeds."""
    def __init__(self):
        self.calls = []
        self.cfg_dir = None
    def __call__(self, *args, check=True, timeout=120):
        a = list(args)
        self.calls.append(a)
        if a[:2] == ["rm", "-f"]:
            raise subprocess.TimeoutExpired(cmd="docker", timeout=timeout)
        if a[:2] == ["network", "create"]:
            return _cp(a, 0, a[-1] + "\n")
        if a[:1] == ["create"]:
            return _cp(a, 0, "ctrid\n")
        if a[:1] == ["logs"]:
            return _cp(a, 0, "tripline-sidecar ready\n")
        if a[:1] == ["inspect"]:
            return _cp(a, 0, "true\n")
        return _cp(a, 0, "")


def test_sidecar_cleanup_timeout_continues_and_removes_cfg_dir(monkeypatch, tmp_path):
    from tripline import net as net_mod
    fake = TimeoutDocker()
    monkeypatch.setattr(net_mod, "_docker", fake)
    monkeypatch.setattr(net_mod, "ensure_image", lambda: "img")
    sc = Sidecar(tmp_path / "run", run_id="rid")
    with sc:  # __enter__ succeeds (fake docker), __exit__ runs _cleanup with a timeout on rm
        pass
    assert ["network", "rm", sc.network] in fake.calls, "network rm was skipped after the timeout"
    assert sc._cfg_dir is None


def test_finished_run_output_survives_sidecar_cleanup_timeout(no_docker, tmp_path, monkeypatch):
    """On the success path a cleanup timeout must not discard the staged output."""
    from tripline import net as net_mod
    fake = TimeoutDocker()
    monkeypatch.setattr(net_mod, "_docker", fake)
    monkeypatch.setattr(net_mod, "ensure_image", lambda: "img")
    monkeypatch.setattr(run_mod, "Sidecar", net_mod.Sidecar)  # real Sidecar, fake docker
    out = tmp_path / "run"
    trace, ret = _record(out, no_docker)
    assert ret == out.resolve()
    assert (out / "trace.json").exists()          # the finished run was committed
    assert json.loads((out / "trace.json").read_text())["server"]["name"] == SERVER
    assert not list(out.glob(".tripline-stage-*"))
