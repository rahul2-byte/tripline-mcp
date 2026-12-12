"""TRIP-16: cleanup.remove_stale() — mocked unit tests plus one guarded real-Docker test.

Liveness is judged by machine id + boot id + pid namespace + pid (never a bare pid):
machine ids must be present and equal; then a different boot id means stale, or the same
boot id and the same pid namespace with a dead owner pid. Any unknown/empty identity means
"indeterminate — delete nothing", and empty labels are never written.
remove_stale() raises CleanupError (RuntimeError) when listing or removal fails.
"""
import os
import subprocess
import sys

import pytest

from tripline import cleanup
from tripline.cleanup import CleanupError, remove_stale
from tripline.net import docker_available


def _cp(args, rc=0, out="", err=""):
    return subprocess.CompletedProcess(list(args), rc, out, err)


def dead_pid() -> int:
    """A PID that is guaranteed not to exist any more (reaped child, not reused)."""
    for _ in range(10):
        p = subprocess.Popen([sys.executable, "-c", "pass"])
        p.wait()
        try:
            os.kill(p.pid, 0)
        except ProcessLookupError:
            return p.pid
    raise RuntimeError("could not find a dead pid")


def _row(name, owner=None, boot="MY", ns="MY", machine="MY"):
    if boot == "MY":
        boot = cleanup._boot_id()
    if ns == "MY":
        ns = cleanup._pid_ns()
    if machine == "MY":
        machine = cleanup._machine_id()
    labels = ["tripline=1"]
    if owner is not None:
        labels.append(f"tripline.owner={owner}")
    if boot is not None:
        labels.append(f"tripline.boot={boot}")
    if ns is not None:
        labels.append(f"tripline.pidns={ns}")
    if machine is not None:
        labels.append(f"tripline.machine={machine}")
    return f"{name}\t{','.join(labels)}\n"


class FakeDocker:
    def __init__(self, ps="", nets="", rm_rc=0, inspect_rc=0):
        self.calls = []
        self.ps_out, self.nets_out = ps, nets
        self.rm_rc, self.inspect_rc = rm_rc, inspect_rc
        self.inspect_err = "Error: No such object: x"

    def __call__(self, *args, timeout=60):
        a = list(args)
        self.calls.append(a)
        if a[:2] == ["ps", "-a"]:
            return _cp(a, 0, self.ps_out)
        if a[:2] == ["network", "ls"]:
            return _cp(a, 0, self.nets_out)
        if a[:2] in (["rm", "-f"], ["network", "rm"]):
            return _cp(a, self.rm_rc, "", "rm failed" if self.rm_rc else "")
        if a[:1] == ["inspect"] or a[:2] == ["network", "inspect"]:
            return _cp(a, self.inspect_rc, "", self.inspect_err if self.inspect_rc else "{}")
        raise AssertionError(f"unexpected docker call {a}")

    def rm_calls(self):
        return [c for c in self.calls if c[:2] in (["rm", "-f"], ["network", "rm"])]


def test_same_machine_boot_ns_dead_pid_removed_live_kept(monkeypatch):
    dead = dead_pid()
    fake = FakeDocker(
        ps=_row("tripline-dead-ctr", dead) + _row("tripline-live-ctr", os.getpid())
             + _row("tripline-noowner-ctr", None),
        nets=_row("tripline-dead-net", dead) + _row("tripline-live-net", os.getpid()),
    )
    monkeypatch.setattr(cleanup, "_docker", fake)
    removed = remove_stale()
    assert removed == ["tripline-dead-ctr", "tripline-dead-net"]
    assert ["rm", "-f", "tripline-dead-ctr"] in fake.rm_calls()
    assert ["network", "rm", "tripline-dead-net"] in fake.rm_calls()
    assert not [c for c in fake.rm_calls() if "live" in c[-1] or "noowner" in c[-1]]


def test_different_boot_id_is_stale(monkeypatch):
    dead = dead_pid()
    fake = FakeDocker(ps=_row("ctr-other-boot", dead, boot="00000000-0000-0000-0000-000000000000"),
                      nets=_row("net-other-boot", dead, boot="00000000-0000-0000-0000-000000000000"))
    monkeypatch.setattr(cleanup, "_docker", fake)
    assert remove_stale() == ["ctr-other-boot", "net-other-boot"]


def test_different_pid_namespace_is_skipped(monkeypatch):
    dead = dead_pid()
    fake = FakeDocker(ps=_row("ctr-other-ns", dead, ns="ns:/other"),
                      nets=_row("net-other-ns", dead, ns="ns:/other"))
    monkeypatch.setattr(cleanup, "_docker", fake)
    assert remove_stale() == []
    assert fake.rm_calls() == []


def test_different_machine_is_skipped(monkeypatch):
    """A shared/remote Docker daemon: resources from another machine are never touched."""
    dead = dead_pid()
    fake = FakeDocker(ps=_row("ctr-other-machine", dead, machine="other-machine-id"),
                      nets=_row("net-other-machine", dead, machine="other-machine-id"))
    monkeypatch.setattr(cleanup, "_docker", fake)
    assert remove_stale() == []
    assert fake.rm_calls() == []


def test_empty_boot_id_deletes_nothing(monkeypatch):
    """Unknown boot id is indeterminate: even a dead owner must not be deleted."""
    dead = dead_pid()
    monkeypatch.setattr(cleanup, "_boot_id", lambda: "")
    fake = FakeDocker(ps=_row("ctr-dead", dead), nets=_row("net-dead", dead))
    monkeypatch.setattr(cleanup, "_docker", fake)
    assert remove_stale() == []
    assert fake.rm_calls() == []


def test_empty_machine_id_deletes_nothing(monkeypatch):
    dead = dead_pid()
    monkeypatch.setattr(cleanup, "_machine_id", lambda: "")
    fake = FakeDocker(ps=_row("ctr-dead", dead), nets=_row("net-dead", dead))
    monkeypatch.setattr(cleanup, "_docker", fake)
    assert remove_stale() == []
    assert fake.rm_calls() == []


def test_empty_pid_ns_deletes_nothing(monkeypatch):
    dead = dead_pid()
    monkeypatch.setattr(cleanup, "_pid_ns", lambda: "")
    fake = FakeDocker(ps=_row("ctr-dead", dead, ns=None), nets=_row("net-dead", dead, ns=None))
    monkeypatch.setattr(cleanup, "_docker", fake)
    assert remove_stale() == []
    assert fake.rm_calls() == []


def test_missing_labels_are_skipped(monkeypatch):
    """Old-style resources (no machine/boot/pidns labels) must never be touched."""
    dead = dead_pid()
    old_style = f"old-ctr\ttripline=1,tripline.owner={dead}\n"
    fake = FakeDocker(ps=old_style, nets=old_style.replace("old-ctr", "old-net"))
    monkeypatch.setattr(cleanup, "_docker", fake)
    assert remove_stale() == []
    assert fake.rm_calls() == []


def test_base_labels_never_writes_empty_labels(monkeypatch):
    monkeypatch.setattr(cleanup, "_boot_id", lambda: "")
    monkeypatch.setattr(cleanup, "_pid_ns", lambda: "")
    monkeypatch.setattr(cleanup, "_machine_id", lambda: "")
    labels = cleanup.base_labels()
    assert labels == ["tripline=1", f"tripline.owner={os.getpid()}"]
    assert all("=" in l and not l.endswith("=") for l in labels)


def test_base_labels_include_machine(monkeypatch):
    monkeypatch.setattr(cleanup, "_machine_id", lambda: "machine-abc")
    labels = cleanup.base_labels()
    assert "tripline.machine=machine-abc" in labels


def test_only_queries_tripline_labelled_resources(monkeypatch):
    fake = FakeDocker()
    monkeypatch.setattr(cleanup, "_docker", fake)
    assert remove_stale() == []
    queries = [c for c in fake.calls if c[:2] in (["ps", "-a"], ["network", "ls"])]
    assert len(queries) == 2
    for q in queries:
        assert "--filter" in q and "label=tripline=1" in q


def test_concurrent_runs_keep_all_live_owners(monkeypatch):
    dead = dead_pid()
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        fake = FakeDocker(
            ps=_row("ctr-run-A", os.getpid()) + _row("ctr-run-B", other.pid)
               + _row("ctr-run-dead", dead),
            nets=_row("net-run-A", os.getpid()) + _row("net-run-B", other.pid)
               + _row("net-run-dead", dead),
        )
        monkeypatch.setattr(cleanup, "_docker", fake)
        assert remove_stale() == ["ctr-run-dead", "net-run-dead"]
        assert not [c for c in fake.rm_calls() if "run-A" in c[-1] or "run-B" in c[-1]]
    finally:
        other.kill()
        other.wait()


def test_non_numeric_owner_skipped(monkeypatch):
    fake = FakeDocker(ps="weird\ttripline=1,tripline.owner=notapid,tripline.boot=x,tripline.pidns=y,"
                         "tripline.machine=z\n")
    monkeypatch.setattr(cleanup, "_docker", fake)
    assert remove_stale() == []
    assert fake.rm_calls() == []


# --- item 8: failures raise CleanupError after attempting all removals ---------------

def test_cleanup_error_is_runtime_error():
    assert issubclass(CleanupError, RuntimeError)


def test_remove_stale_dead_daemon_raises(monkeypatch):
    def dead(*a, **kw):
        raise subprocess.TimeoutExpired(cmd="docker", timeout=60)
    monkeypatch.setattr(cleanup, "_docker", dead)
    with pytest.raises(CleanupError) as ei:
        remove_stale()
    assert "cannot list" in str(ei.value)


def test_remove_stale_docker_missing_raises(monkeypatch):
    def missing(*a, **kw):
        raise FileNotFoundError("docker")
    monkeypatch.setattr(cleanup, "_docker", missing)
    with pytest.raises(CleanupError):
        remove_stale()


def test_remove_stale_listing_failure_raises(monkeypatch):
    def failing(*a, **kw):
        return _cp(list(a), 1, "", "daemon down")
    monkeypatch.setattr(cleanup, "_docker", failing)
    with pytest.raises(CleanupError) as ei:
        remove_stale()
    assert "daemon down" in str(ei.value)


def test_remove_stale_removal_failure_raises_and_names_removed_and_failed(monkeypatch):
    dead = dead_pid()
    fake = FakeDocker(ps=_row("ctr-dead", dead) + _row("ctr-dead2", dead),
                      nets=_row("net-dead", dead), rm_rc=1, inspect_rc=0)  # still exists
    monkeypatch.setattr(cleanup, "_docker", fake)
    with pytest.raises(CleanupError) as ei:
        remove_stale()
    msg = str(ei.value)
    assert "ctr-dead" in msg and "ctr-dead2" in msg and "net-dead" in msg  # what failed
    assert "removed" in msg


def test_remove_stale_already_gone_is_not_a_failure(monkeypatch):
    dead = dead_pid()
    # rm fails but the resource is already gone (inspect rc != 0)
    fake = FakeDocker(ps=_row("ctr-dead", dead), nets=_row("net-dead", dead),
                      rm_rc=1, inspect_rc=1)
    monkeypatch.setattr(cleanup, "_docker", fake)
    assert remove_stale() == []  # no raise


def test_remove_stale_inspect_failing_for_another_reason_is_a_failure(monkeypatch):
    fake = FakeDocker(ps=_row("ctr-dead", dead_pid()), rm_rc=1, inspect_rc=1)
    fake.inspect_err = "Cannot connect to the Docker daemon"
    monkeypatch.setattr(cleanup, "_docker", fake)
    with pytest.raises(CleanupError, match="ctr-dead"):
        remove_stale()


# --- real Docker, guarded so the test can only remove its own resources -------------

@pytest.mark.docker
@pytest.mark.skipif(not docker_available(), reason="Docker not available")
def test_remove_stale_with_real_docker_guarded(monkeypatch):
    """Runs the real remove_stale() against the real daemon, but the docker calls are
    guarded: a removal (or inspect) of any resource the test did not create itself is
    refused, so other people's resources on this shared daemon are never touched."""
    import secrets
    tag = secrets.token_hex(4)
    dead = dead_pid()
    boot, ns, machine = cleanup._boot_id(), cleanup._pid_ns(), cleanup._machine_id()

    def labels_for(owner, boot_label=None, machine_label=None, with_identity=True):
        ls = ["tripline=1", f"tripline.owner={owner}"]
        if with_identity:
            ls += [f"tripline.pidns={ns}", f"tripline.boot={boot_label or boot}",
                   f"tripline.machine={machine_label or machine}"]
        return ls

    ctr_dead = f"tripline-stale-test-{tag}-dead"
    ctr_live = f"tripline-stale-test-{tag}-live"
    ctr_noowner = f"tripline-stale-test-{tag}-noowner"
    ctr_unlabelled = f"tripline-stale-test-{tag}-unlabelled"
    ctr_oldstyle = f"tripline-stale-test-{tag}-oldstyle"
    ctr_otherboot = f"tripline-stale-test-{tag}-otherboot"
    ctr_othermachine = f"tripline-stale-test-{tag}-othermachine"
    net_dead = f"tripline-stale-test-{tag}-net"
    mine = {ctr_dead, ctr_live, ctr_noowner, ctr_unlabelled, ctr_oldstyle, ctr_otherboot,
            ctr_othermachine, net_dead}

    subprocess.run(["docker", "network", "create", "--internal",
                    *[a for l in labels_for(dead) for a in ("--label", l)], net_dead],
                   capture_output=True, check=True)
    for name, ls in (
        (ctr_dead, labels_for(dead)),
        (ctr_live, labels_for(os.getpid())),
        (ctr_noowner, ["tripline=1", f"tripline.pidns={ns}", f"tripline.boot={boot}",
                       f"tripline.machine={machine}"]),
        (ctr_unlabelled, [f"tripline.owner={dead}"]),                       # no tripline=1 label
        (ctr_oldstyle, ["tripline=1", f"tripline.owner={dead}"]),             # no identity labels
        (ctr_otherboot, labels_for(dead, boot_label="00000000-0000-0000-0000-000000000000")),
        (ctr_othermachine, labels_for(dead, machine_label="another-machine-id")),
    ):
        subprocess.run(["docker", "create", "--name", name,
                        *[a for l in ls for a in ("--label", l)], "alpine:3", "true"],
                       capture_output=True, check=True)

    real_docker = cleanup._docker

    def guarded(*args, **kw):
        a = list(args)
        if a[-1] not in mine and (a[:2] in (["rm", "-f"], ["network", "rm"], ["inspect"], ["network", "inspect"])):
            return _cp(a, 1, "", "guarded: not this test's resource")
        return real_docker(*args, **kw)

    monkeypatch.setattr(cleanup, "_docker", guarded)
    try:
        removed = remove_stale()
        assert removed == sorted([ctr_dead, ctr_otherboot, net_dead])
        # everything the test created that should survive still exists
        for name in (ctr_live, ctr_noowner, ctr_unlabelled, ctr_oldstyle, ctr_othermachine):
            p = subprocess.run(["docker", "inspect", "--format", "{{.Id}}", name],
                               capture_output=True, text=True)
            assert p.returncode == 0, name
        for name in (ctr_dead, ctr_otherboot):
            p = subprocess.run(["docker", "inspect", "--format", "{{.Id}}", name],
                               capture_output=True, text=True)
            assert p.returncode != 0, name
    finally:
        # remove only our own test resources, by name
        subprocess.run(["docker", "rm", "-f", *mine], capture_output=True)
        subprocess.run(["docker", "network", "rm", net_dead], capture_output=True)
