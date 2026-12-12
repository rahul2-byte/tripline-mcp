"""Remove stale Tripline Docker resources (TRIP-16).

Every container and network Tripline creates is labelled `tripline=1`,
`tripline.owner=<host pid>`, `tripline.pidns=<pid namespace>`, `tripline.boot=<boot id>` and
`tripline.machine=<machine id>` (plus `tripline.run=<run id>` for the resources of one run).
Labels whose value cannot be read are never written (an empty label is meaningless).

`remove_stale()` deletes the resources of runs that are provably dead and returns their
names. Liveness is never judged by a bare pid (wrong across pid namespaces and machines):
machine ids must be present and equal (a shared/remote Docker daemon hosts other
machines' resources); then a different boot id means stale, or the same boot id and the
same pid namespace with a dead owner pid. Any unknown/empty identity (boot id, machine
id, pid namespace unreadable) means indeterminate: delete nothing.

Failures are reported: if listing or any removal fails (docker missing, unreachable,
timeout, non-zero exit), remove_stale() raises CleanupError after attempting all removals,
naming what was removed and what failed. A resource that is already gone is not a failure.

Safety rules: it only ever queries resources labelled `tripline=1`, only removes resources
that carry the full identity label set, and never touches a resource whose owner PID is
alive (a live run), so concurrent runs are safe. It never prunes.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

TRIPLINE_LABEL = "tripline=1"
OWNER_LABEL = "tripline.owner"
PIDNS_LABEL = "tripline.pidns"
BOOT_LABEL = "tripline.boot"
MACHINE_LABEL = "tripline.machine"


class CleanupError(RuntimeError):
    """remove_stale() could not list or remove something."""


def _docker(*args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    except OSError:
        return ""


def _pid_ns() -> str:
    try:
        return os.readlink("/proc/self/ns/pid")
    except OSError:
        return ""


def _machine_id() -> str:
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            v = Path(p).read_text(encoding="ascii").strip()
            if v:
                return v
        except OSError:
            continue
    return ""


def base_labels() -> list[str]:
    """Labels every Tripline-created container/network carries. A label whose value cannot
    be read is never written — an empty label would be meaningless (and would make the
    resource look foreign/stale to others)."""
    labels = [TRIPLINE_LABEL, f"{OWNER_LABEL}={os.getpid()}"]
    ns, boot, machine = _pid_ns(), _boot_id(), _machine_id()
    if ns:
        labels.append(f"{PIDNS_LABEL}={ns}")
    if boot:
        labels.append(f"{BOOT_LABEL}={boot}")
    if machine:
        labels.append(f"{MACHINE_LABEL}={machine}")
    return labels


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists but is not ours: treat as alive
    except OSError:
        return True
    return True


def _parse_labels(s: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for kv in s.split(","):
        k, _, v = kv.partition("=")
        if k:
            out[k] = v
    return out


def _labeled(kind: str) -> list[tuple[str, dict[str, str]]]:
    """(name, labels) of all resources carrying the tripline=1 label.
    Raises CleanupError when the listing fails (docker missing/unreachable/timeout)."""
    if kind == "container":
        args = ("ps", "-a", "--filter", f"label={TRIPLINE_LABEL}", "--format", "{{.Names}}\t{{.Labels}}")
    else:
        args = ("network", "ls", "--filter", f"label={TRIPLINE_LABEL}", "--format", "{{.Name}}\t{{.Labels}}")
    try:
        p = _docker(*args)
    except (OSError, subprocess.SubprocessError) as e:
        raise CleanupError(f"cannot list {kind}s (docker missing/unreachable/timeout): {e}") from e
    if p.returncode != 0:
        raise CleanupError(f"cannot list {kind}s: {(p.stderr or p.stdout).strip()}")
    out = []
    for line in p.stdout.splitlines():
        if not line.strip():
            continue
        name, _, labels = line.partition("\t")
        out.append((name, _parse_labels(labels)))
    return out


def _stale(labels: dict[str, str], my_machine: str, my_boot: str, my_ns: str) -> bool:
    """Is this labelled resource provably from a dead run on this machine and boot?"""
    owner = labels.get(OWNER_LABEL) or ""
    if not owner.isdigit():
        return False                       # no owner label: never touch
    machine = labels.get(MACHINE_LABEL) or None
    boot = labels.get(BOOT_LABEL) or None
    ns = labels.get(PIDNS_LABEL) or None
    if not my_machine or not machine:
        return False                       # machine identity unknown: delete nothing
    if machine != my_machine:
        return False                       # another machine (shared/remote daemon): skip
    if not my_boot or not boot:
        return False                       # boot id unknown: delete nothing
    if boot != my_boot:
        return True                        # different boot: stale
    if not my_ns or not ns:
        return False                       # pid namespace unknown: skip
    if ns != my_ns:
        return False                       # different pid namespace: pids not comparable
    return not _pid_alive(int(owner))      # same machine + boot + namespace: pid check


def remove_stale() -> list[str]:
    """Remove containers and networks labelled tripline=1 that belong to a dead run
    (see _stale). Never touches resources of a live run, resources with missing or
    unknown identity labels, or anything not labelled tripline=1. Returns the sorted
    names of what was removed. Raises CleanupError if listing or any removal failed
    (after attempting all removals); a resource already gone is not a failure."""
    removed: list[str] = []
    failures: list[str] = []
    list_errors: list[str] = []
    my_machine, my_boot, my_ns = _machine_id(), _boot_id(), _pid_ns()
    for kind in ("container", "network"):
        try:
            items = _labeled(kind)
        except CleanupError as e:
            list_errors.append(str(e))
            continue
        for name, labels in items:
            if not _stale(labels, my_machine, my_boot, my_ns):
                continue
            if kind == "container":
                rm_args, insp_args = ("rm", "-f", name), ("inspect", name)
            else:
                rm_args, insp_args = ("network", "rm", name), ("network", "inspect", name)
            try:
                p = _docker(*rm_args)
            except (OSError, subprocess.SubprocessError) as e:
                failures.append(f"{name}: {e}")
                continue
            if p.returncode == 0:
                removed.append(name)
                continue
            # removal failed: a resource that is already gone is not a failure
            try:
                insp = _docker(*insp_args)
            except (OSError, subprocess.SubprocessError):
                insp = None
            if insp is not None and insp.returncode != 0 and "no such" in (insp.stderr or "").lower():
                continue  # already gone
            failures.append(f"{name}: {(p.stderr or p.stdout).strip() or p.returncode}")
    if list_errors or failures:
        raise CleanupError(
            "remove_stale: removed [" + ", ".join(sorted(removed)) + "]; "
            + "; ".join(list_errors + failures))
    return sorted(removed)
