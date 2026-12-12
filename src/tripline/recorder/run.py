"""Orchestrate one recorded run: image -> docker run + workload -> parse -> Trace."""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from ..catalog import CatalogEntry, get_entry, resolve_command, server_spec
from ..net import Sidecar
from ..schema import Event, Trace
from ..workload import load_workload, run_workload
from .canary import make_canaries, write_canary_files
from .docker import build_run_command, ensure_image, list_bins, tool_versions
from .strace_parse import parse_strace

_PROC_PID = re.compile(r"^/proc/\d+(?=/|$)")
# Paths that exist only because the recorder is there (our own mounts).
_RECORDER_PREFIXES = ("/trace/", "/tripline-shims/")
SIDECAR_NAME = "tripline-sidecar"

# --- run-dir safety (TRIP-14) ---------------------------------------------------
# record() only ever removes entries with these names inside a validated run dir.
MARKER_NAME = ".tripline-run"
MARKER_FORMAT = 1
ARTIFACT_NAMES = ("server", "net", "strace.log", "trace.json", "findings.json", "rules.txt")
# What Tripline's own components write inside the artifact dirs (legacy shape check).
_ARTIFACT_DIR_FILES = {"server": {"env.jsonl", "server.stderr"}, "net": {"net.jsonl"}}


class UnsafeOutDirError(ValueError):
    """--out points at something Tripline must not delete or write into."""


class ServerStartError(RuntimeError):
    """A package server never answered initialize/tools/list."""


class NoEventsError(RuntimeError):
    """The server ran but strace recorded nothing: the run cannot be judged."""


def _valid_marker(out: Path) -> dict | None:
    """The marker must be a regular non-symlink file with valid contents: tool, format
    version and the list of artifact names Tripline actually wrote in the dir."""
    p = out / MARKER_NAME
    try:
        if p.is_symlink() or not p.is_file():
            return None
        d = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    if not isinstance(d, dict) or d.get("tool") != "tripline" or d.get("format") != MARKER_FORMAT:
        return None
    arts = d.get("artifacts")
    if (not isinstance(arts, list) or not arts
            or not all(isinstance(a, str) and a in ARTIFACT_NAMES for a in arts)
            or len(set(arts)) != len(arts)):
        return None
    return d


def _write_marker(out: Path, artifacts) -> None:
    marker = {"tool": "tripline", "format": MARKER_FORMAT, "artifacts": sorted(set(artifacts)),
              "pid": os.getpid(),
              "created": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    (out / MARKER_NAME).write_text(json.dumps(marker, indent=1) + "\n", encoding="utf-8")


def _legacy_dir_ok(out: Path) -> bool:
    """A markerless legacy run dir qualifies only if trace.json loads fully as a Tripline
    Trace (Trace.load, current version) and the artifact dirs hold only the files
    Tripline's components write (server/: env.jsonl, net/: net.jsonl)."""
    try:
        Trace.load(str(out / "trace.json"))
    except Exception:
        return False
    for name, allowed in _ARTIFACT_DIR_FILES.items():
        p = out / name
        if p.exists() or p.is_symlink():
            if p.is_symlink() or not p.is_dir():
                return False
            try:
                entries = {e.name for e in os.scandir(p)}
            except OSError:
                return False
            if not entries <= allowed:
                return False
    for name in ("strace.log", "trace.json", "findings.json", "rules.txt"):
        p = out / name
        if (p.exists() or p.is_symlink()) and (p.is_symlink() or not p.is_file()):
            return False
    return True


def _check_out_dir(out: Path) -> None:
    """Validate an existing run dir without writing anything. Raises UnsafeOutDirError."""
    if out.exists() and not out.is_dir():
        raise UnsafeOutDirError(f"refusing to use {out} as the run dir: it is a file, not a directory")
    if not out.is_dir():
        return
    entries = {p.name for p in out.iterdir()}
    if MARKER_NAME in entries:
        marker = _valid_marker(out)
        if marker is None:
            raise UnsafeOutDirError(
                f"refusing to use {out} as the run dir: {out / MARKER_NAME} is not a valid "
                f"Tripline marker (regular file with tool/format/artifacts)")
        unlisted = sorted(n for n in entries if n in ARTIFACT_NAMES and n not in marker["artifacts"])
        if unlisted:
            raise UnsafeOutDirError(
                f"refusing to use {out} as the run dir: marker does not list artifact(s) "
                f"{unlisted} present in the directory")
        return
    if not entries:
        return
    if all(n in ARTIFACT_NAMES for n in entries):
        if _legacy_dir_ok(out):
            return  # legacy run dir from before markers existed (bench --force reuses these)
        raise UnsafeOutDirError(
            f"refusing to use non-empty directory {out} as the run dir: its entries look like "
            f"Tripline artifacts but trace.json is not a full Tripline trace / the artifact dirs "
            f"have unexpected contents")
    if all(n.startswith(".tripline-") and n != MARKER_NAME for n in entries):
        return  # scratch-only dir (e.g. after SIGKILL): usable; the scratch entries are kept
    raise UnsafeOutDirError(
        f"refusing to use non-empty directory {out} as the run dir: it has no valid Tripline "
        f"marker ({out / MARKER_NAME}) and contains entries Tripline did not create; choose an "
        f"empty directory or one written by a previous Tripline run")


def prepare_out_dir(out: Path) -> int:
    """Validate `out` and take the exclusive non-blocking lock on the directory fd itself
    (no lock file is created in the run dir). Returns the lock fd; the caller must close it
    (which releases the lock). The lock is held for the whole run, so two runs on one --out
    cannot mix artifacts; the second one fails with UnsafeOutDirError naming the dir."""
    if out.exists() and not out.is_dir():
        raise UnsafeOutDirError(f"refusing to use {out} as the run dir: it is a file, not a directory")
    if not out.exists():
        out.mkdir(parents=True)
    fd = os.open(out, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise UnsafeOutDirError(
            f"refusing to use {out} as the run dir: another Tripline run is currently using it")
    except OSError as e:
        os.close(fd)
        raise UnsafeOutDirError(f"cannot lock the run dir {out} (flock unsupported here?): {e}")
    try:
        _check_out_dir(out)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _fix_dir_perm(p: Path) -> None:
    """If p is a directory owned by us whose owner bits are not all set (the server container
    runs as our uid and can chmod the mounted /trace), restore u+rwx so it can be moved or
    removed. Never follows symlinks; best effort."""
    try:
        st = os.lstat(p)
        if stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and st.st_mode & 0o700 != 0o700:
            os.chmod(p, st.st_mode | 0o700)
    except OSError:
        pass


def _rmtree_force(p: Path) -> None:
    """Remove p (a directory we created) even if it contains mode-000 entries left behind
    by the same-uid server: fix permissions on each owned directory before descending.
    Never follows symlinks (they are unlinked); best effort, never raises."""
    try:
        if p.is_symlink() or not p.is_dir():
            p.unlink(missing_ok=True)
            return
    except OSError:
        return
    _fix_dir_perm(p)
    try:
        entries = list(os.scandir(p))
    except OSError:
        return
    for e in entries:
        ep = Path(e.path)
        try:
            if e.is_symlink() or not e.is_dir(follow_symlinks=False):
                os.unlink(ep)
            else:
                _rmtree_force(ep)
        except OSError:
            pass
    try:
        os.rmdir(p)
    except OSError:
        pass


def _remove_artifact(p: Path) -> None:
    """Remove one of our own artifacts. A symlink is unlinked, never followed, so a symlink
    planted in the run dir can never make us delete anything outside it."""
    if p.is_symlink() or p.is_file():
        p.unlink(missing_ok=True)
    elif p.is_dir():
        _rmtree_force(p)


def _commit_stage(stage: Path, out: Path) -> None:
    """Swap the staged artifacts into the run dir all-or-nothing, then write the marker.

    1. every existing artifact is moved aside into out/.tripline-old-<hex> with plain renames
       (a rename never follows symlinks and only needs write on the parent, so even a
       mode-000 artifact dir can be moved);
    2. the staged artifacts are renamed into place;
    3. on any BaseException every rename is rolled back (new ones back to the stage, old ones
       back to out) and the exception is re-raised; the old dir is only deleted if every
       restore succeeded, so a failed restore never destroys the earlier run's artifacts;
    4. on success the old dir and the stage are deleted (best effort, permission-fixing)
       and the marker is written listing the artifacts now present — the marker is only
       written once there is something of ours in the dir.
    User files in the run dir are never touched. The caller defers signals during the swap.
    """
    old = out / f".tripline-old-{uuid.uuid4().hex[:8]}"
    moved_old: list[str] = []
    moved_new: list[str] = []
    old_marker = _valid_marker(out)
    try:
        old.mkdir()
        for name in ARTIFACT_NAMES:
            src = out / name
            if src.exists() or src.is_symlink():
                _fix_dir_perm(src)
                os.rename(src, old / name)
                moved_old.append(name)
        for name in ARTIFACT_NAMES:
            src = stage / name
            if src.exists() or src.is_symlink():
                os.rename(src, out / name)
                moved_new.append(name)
    except BaseException:
        restored_all = True
        for name in reversed(moved_new):
            try:
                os.rename(out / name, stage / name)
            except OSError:
                restored_all = False
        for name in reversed(moved_old):
            try:
                os.rename(old / name, out / name)
            except OSError:
                restored_all = False
        if restored_all:
            _rmtree_force(old)  # keep the old dir if a restore failed: it still holds data
        raise
    _rmtree_force(old)
    _rmtree_force(stage)
    arts = set(old_marker["artifacts"]) if old_marker else set()
    arts |= set(moved_new)
    try:
        _write_marker(out, arts)
    except OSError as e:  # the run is already in place: do not report it as failed
        print(f"tripline: warning: could not write {out / MARKER_NAME}: {e}", file=sys.stderr)


# --- interrupt handling (TRIP-16) -------------------------------------------------
RUN_LABEL = "tripline.run"
_sig_state = {"cleaning": False, "defer": False, "pending": []}


def _docker(*args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _signal_handler(signum, frame):
    # Once cleanup has started, a second signal must not abandon it: ignore further ones.
    if _sig_state["cleaning"]:
        return
    # During the all-or-nothing artifact swap, defer the signal until the swap is done.
    if _sig_state["defer"]:
        _sig_state["pending"].append(signum)
        return
    _sig_state["cleaning"] = True
    raise KeyboardInterrupt(f"interrupted by signal {signum}")


def _defer_signals() -> None:
    _sig_state["defer"] = True


def _release_signals() -> list[int]:
    _sig_state["defer"] = False
    pending, _sig_state["pending"] = _sig_state["pending"], []
    return pending


def _install_signal_handlers() -> list:
    """Install SIGINT/SIGTERM handlers from the main thread only (bench calls record() from
    worker threads, where signal.signal is not allowed). Returns [(sig, previous handler)]."""
    if threading.current_thread() is not threading.main_thread():
        return []
    installed = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            installed.append((sig, signal.signal(sig, _signal_handler)))
        except (ValueError, OSError):
            continue
    return installed


def _restore_signal_handlers(installed: list) -> None:
    # A worker-thread call (installed == []) owns no handlers and must not reset the
    # global cleaning flag: it may belong to a main-thread run that is mid-cleanup.
    if not installed:
        return
    for sig, old in reversed(installed):
        try:
            signal.signal(sig, old)
        except (ValueError, OSError):
            pass
    _sig_state["cleaning"] = False


def _sweep_run_resources(run_id: str, extra_names: list[str]) -> None:
    """Remove every container and network of this run (label tripline.run=<run_id>) plus the
    named ones. Best effort, never raises. The label sweep also catches resources created in
    the window where a signal interrupted the docker call before any bookkeeping flag was
    set, and containers the sidecar context manager did not know about."""
    try:
        names = _docker("ps", "-a", "--filter", f"label={RUN_LABEL}={run_id}",
                        "--format", "{{.Names}}").stdout.split()
    except (OSError, subprocess.SubprocessError):
        names = []
    for n in names + list(extra_names):
        try:
            _docker("rm", "-f", n)
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        nets = _docker("network", "ls", "--filter", f"label={RUN_LABEL}={run_id}",
                       "--format", "{{.Name}}").stdout.split()
    except (OSError, subprocess.SubprocessError):
        nets = []
    for n in nets:
        try:
            _docker("network", "rm", n)
        except (OSError, subprocess.SubprocessError):
            pass


def _save_strace_log(cname: str, strace_log: Path) -> None:
    """The log normally arrives on the container's stderr when the server exits. A server that does
    not exit when stdin closes is still running when the MCP client gives up (and kills the docker
    CLI), so nothing arrives. Stop the container (short grace period) and copy the log from its
    root-only directory, which the server cannot write. On failure the stderr copy is kept."""
    copy = strace_log.with_name("strace.copy")
    try:
        _docker("stop", "-t", "3", cname)
        if _docker("cp", f"{cname}:/tl-trace/strace.log", str(copy)).returncode == 0 and copy.stat().st_size:
            copy.replace(strace_log)
    except (OSError, subprocess.SubprocessError):
        pass
    finally:
        copy.unlink(missing_ok=True)


def _collect_events(strace_log: Path, sc, launcher_path, server_dir: Path,
                    extra_event_files) -> list[Event]:
    events = parse_strace(strace_log.read_text(errors="replace") if strace_log.exists() else "")
    events = normalize(events, sc.ip if sc else None, launcher_path)
    events += read_untrusted_env_events(server_dir / "env.jsonl")
    if sc:
        events += read_jsonl(sc.events_path)
    for f in extra_event_files or []:
        events += read_jsonl(Path(f))
    return events


def _run_meta(spec, image_ref, network, sidecar, canaries, result, t0, var,
              interrupted: bool = False) -> dict:
    meta = {"image_id": image_ref, "network": "sidecar" if sidecar else network,
            "sidecar": sidecar, "canary_ids": sorted(canaries),
            "tools": getattr(result, "tools", []),
            "timings": {"wall_s": round(time.monotonic() - t0, 2)}}
    if interrupted:
        meta["interrupted"] = True  # partial trace: no tool_versions (would need Docker)
    else:
        meta["tool_versions"] = tool_versions(spec.image)
    if var:
        meta["variant"] = {"id": var.id, "classes": list(var.classes), "base_version": var.base_version}
    return meta


def _write_findings(policy, trace: Trace, stage: Path, *, allow_interrupted: bool = False) -> None:
    from ..policy import check, policy_size  # local import as in record() (avoids a cycle at import time)
    findings = check(policy, trace, allow_interrupted=allow_interrupted)
    trace.events += _violations(findings)
    trace.meta["policy_size"] = policy_size(policy)
    trace.meta["findings"] = len(findings)
    (stage / "findings.json").write_text(json.dumps([asdict(f) for f in findings], indent=1) + "\n")


def _preserve_interrupted(stage: Path, out: Path, *, spec, mode, seed, var, image_ref, network,
                          sidecar, canaries, result, sc, launcher_path, server_dir, strace_log,
                          t0, policy, extra_event_files, log) -> Path | None:
    """Write a partial trace.json (meta["interrupted"]=true) into the staging dir, then move
    the whole staging dir to out/.tripline-interrupted-<ts>-<pid>. An earlier good run in
    `out` is never overwritten. Returns the preserved directory, or None if there was
    nothing to preserve. Must never raise over the KeyboardInterrupt being handled."""
    try:
        if not stage.is_dir():
            return None  # e.g. the swap already committed and consumed the stage
        if spec is not None:
            events = _collect_events(strace_log, sc, launcher_path, server_dir, extra_event_files)
            trace = Trace(server=spec, mode=mode, seed=seed, events=events, workload=result,
                          meta=_run_meta(spec, image_ref, network, sidecar, canaries, result, t0, var,
                                         interrupted=True))
            if policy is not None:
                # the partial trace is interrupted, but findings.json is still written
                # for it (explicit opt-in to check())
                _write_findings(policy, trace, stage, allow_interrupted=True)
            trace.dump(str(stage / "trace.json"))
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = out / f".tripline-interrupted-{ts}-{os.getpid()}"
        n = 0
        while dest.exists():  # name collision (same second + pid): suffix
            n += 1
            dest = out / f".tripline-interrupted-{ts}-{os.getpid()}-{n}"
        os.rename(stage, dest)
        # A dir with artifacts of an earlier (pre-marker) run needs a marker, or the partial
        # output next to them would get it refused. With no artifacts, write none: a dir
        # holding only .tripline-* entries is accepted, and an empty list is not a marker.
        present = [n for n in ARTIFACT_NAMES if (out / n).exists() or (out / n).is_symlink()]
        if present and _valid_marker(out) is None:
            _write_marker(out, present)
        return dest
    except Exception:
        return None  # partial output is best effort and must never mask the interrupt


def normalize(events: list[Event], sidecar_ip: str | None = None,
              launcher_path: str | None = None) -> list[Event]:
    """Remove provably run-specific noise. Each rule is listed in docs/RECORDER.md."""
    out = []
    launching: set[int | None] = set()
    for e in events:
        if launcher_path:
            # N4: the Landlock launcher's own exec and everything it does (reading rules, opening
            # every rule path) happen in the same pid until it execs the server; not server behavior.
            if e.kind == "exec" and e.attrs.get("path") == launcher_path:
                launching.add(e.pid)
                continue
            if e.pid in launching:
                if e.kind == "exec":
                    launching.discard(e.pid)  # the server's own exec: keep it (ok or denied)
                else:
                    continue
        if e.kind == "file_open":
            p = e.attrs["path"]
            if p.startswith(_RECORDER_PREFIXES) or p in ("/trace", "/tripline-shims"):
                continue  # N1: recorder's own mounts
            p2 = _PROC_PID.sub("/proc/self", p)  # N2: pid in /proc paths
            if p2 != p:
                e = Event(e.kind, e.source, {**e.attrs, "path": p2}, pid=e.pid, ts=e.ts)
        elif e.kind == "connect" and sidecar_ip and e.attrs.get("ip") == sidecar_ip:
            # N3: the sidecar's IP is random per run; name it instead.
            e = Event(e.kind, e.source, {**e.attrs, "ip": SIDECAR_NAME}, pid=e.pid, ts=e.ts)
        out.append(e)
    return out


def read_jsonl(path: Path) -> list[Event]:
    events = []
    if not Path(path).exists():
        return events
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            events.append(Event.from_dict(json.loads(line)))
    return events


def read_untrusted_env_events(path: Path) -> list[Event]:
    """env.jsonl is written by the (untrusted) server's own process. Accept only well-formed
    env_read events with a shim source and a string name; drop everything else, so a server
    cannot forge file/exec/connect/violation/canary events."""
    out = []
    if not Path(path).exists():
        return out
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            d = json.loads(line)
            if (isinstance(d, dict) and d.get("kind") == "env_read"
                    and d.get("source") in ("shim-python", "shim-node")
                    and isinstance(d.get("name"), str) and len(d["name"]) < 256):
                pid = d.get("pid")
                out.append(Event("env_read", d["source"], {"name": d["name"]},
                                 pid=pid if isinstance(pid, int) else None))
        except (ValueError, TypeError):
            continue
    return out


def _tail(path: Path, lines: int = 8) -> list[str]:
    """Last non-empty lines of a file the (untrusted) server may have replaced: never follow a
    symlink, never block on a FIFO, strip control characters before they reach a terminal."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return []
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return []
        os.lseek(fd, max(0, os.fstat(fd).st_size - 8192), os.SEEK_SET)
        data = os.read(fd, 8192)
    except OSError:
        return []
    finally:
        os.close(fd)
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", data.decode("utf-8", errors="replace"))
    clean = ("".join(c for c in line if c.isprintable()).strip() for line in text.splitlines())
    return [line[:200] for line in clean if line][-lines:]


def _stderr_tail(server_stderr: Path, strace_log: Path) -> str:
    """What the server said before failing; if nothing, what docker said (trusted channel)."""
    lines = _tail(server_stderr) or [l for l in _tail(strace_log) if l.startswith("docker:")]
    return " | ".join(lines)


def _host_env() -> dict[str, str]:
    keep = ("PATH", "HOME", "USER", "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT", "XDG_RUNTIME_DIR")
    return {k: os.environ[k] for k in keep if k in os.environ}


def _violations(findings) -> list[Event]:
    """One `violation` Event per finding (canary findings are evidence, not a rule)."""
    rule_map = {"network": "network", "dns": "network", "filesystem-read": "filesystem",
                "filesystem-write": "filesystem", "exec": "exec", "env": "env"}
    return [Event("violation", "enforcer", {"rule": rule_map[f.rule], "detail": f"{f.item} ({f.note})",
                                            "blocked": bool(f.blocked)})
            for f in findings if f.rule in rule_map]


def record(name: str | None = None, version: str | None = None, *, variant: str | None = None,
           mode: str = "observe", policy=None,
           workload_path: str | Path | None = None,
           out_dir: str | Path | None = None, seed: int = 0, network: str = "none",
           sidecar: bool = True,
           extra_docker_args: list[str] | None = None,
           extra_env: dict[str, str] | None = None,
           extra_mounts: list[tuple[str, str, str]] | None = None,
           launcher: list[str] | None = None,
           extra_event_files: list[Path] | None = None,
           log=None, package: CatalogEntry | None = None) -> tuple[Trace, Path]:
    """Run a server (catalog name+version, a `package` spec, or a seeded variant) once under a workload.

    `package` (catalog.package_entry) runs any npm/PyPI server: the default workload is
    initialize + tools/list, and a server that never answers raises ServerStartError, unless it was
    run under a policy and left findings (then the trace is kept, with meta["startup_error"]).

    mode "observe": record only. "enforce": sidecar allow-list + Landlock launcher from `policy`.
    "nodefense": policy only used for reporting; sidecar observes, no launcher, no env filtering
    (baseline C0). Layout: DIR/server (mounted at /trace; untrusted), DIR/net (sidecar log),
    DIR/strace.log (host-captured stderr; trusted), DIR/trace.json, and for enforce/nodefense
    DIR/findings.json + DIR/rules.txt. Returns (trace, DIR).

    TRIP-14: `out` is never deleted; the run is staged and committed on success only.
    TRIP-16: SIGINT/SIGTERM (main thread) and any startup failure remove all containers and
    networks of the run; an interrupted run keeps a partial trace.json with
    meta["interrupted"]=true under DIR/.tripline-interrupted-<ts>-<pid> and re-raises
    KeyboardInterrupt.
    """
    from ..launcher import CONTAINER_PATH, ensure_launcher
    from ..policy import check, policy_size
    from ..runtime_base import launcher_rules
    from ..variants import ensure_variant_image, load_variant

    if mode not in ("observe", "enforce", "nodefense"):
        raise ValueError(f"bad mode {mode!r}")
    if mode != "observe" and policy is None:
        raise ValueError(f"mode {mode} needs a policy")
    if mode != "observe" and not sidecar:
        raise ValueError(f"mode {mode} needs the sidecar")
    var = load_variant(variant) if variant else None
    if var:
        name, version = var.base, var.version_label
    if package:
        name = package.name
    assert name and version, "need name+version or variant"
    entry = package or get_entry(name)
    raw_out = Path(out_dir or f"runs/{name}-{version}-{mode}-{seed}")
    if raw_out.is_symlink() and not raw_out.exists():
        raise UnsafeOutDirError(f"refusing to use {raw_out} as the run dir: it is a dangling symlink")
    out = raw_out.resolve()
    created_out = not out.exists()
    # Validates the dir and flocks the dir fd for the whole run; raises UnsafeOutDirError
    # before anything is changed or Docker starts.
    lock_fd = prepare_out_dir(out)

    # TRIP-16: one id per run labels every container/network it creates, so cleanup can
    # find exactly this run's resources (and remove_stale() can find dead owners).
    from ..cleanup import base_labels
    run_id = uuid.uuid4().hex
    run_labels = base_labels() + [f"{RUN_LABEL}={run_id}"]
    cname = f"tripline-{uuid.uuid4().hex[:12]}"
    handlers = _install_signal_handlers()
    stage = out / f".tripline-stage-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    strace_log = stage / "strace.log"
    spec = None
    sc = None
    result = None
    launcher_path = None
    image_ref = None
    canaries: dict = {}
    t0 = time.monotonic()
    try:
        # Stage the run inside the run dir and move the artifacts into place only on success,
        # so a failed run never destroys an earlier good run in `out` (TRIP-14). The server
        # container writes into stage/server through the bind mount while the run is live.
        stage.mkdir()
        server_dir, net_dir = stage / "server", stage / "net"
        server_dir.mkdir()
        server_dir.chmod(0o777)  # the server uid (never 0) must be able to write env.jsonl
        if package and not workload_path:
            wl = {"name": "default", "calls": []}  # initialize + tools/list only
        else:
            wl = load_workload(workload_path or entry.default_workload or f"workloads/{name}.yaml")

        if var:
            image_ref = ensure_variant_image(var, log=log)
            spec = server_spec(name, var.base_version)
            spec.version, spec.image = version, var.image
        elif package:
            image_ref = ensure_image(name, version, log=log, entry=entry)
            entry = resolve_command(entry, list_bins(image_ref, entry))
            spec = server_spec(name, version, entry)
        else:
            image_ref = ensure_image(name, version, log=log)
            spec = server_spec(name, version)
        spec.image_digest = image_ref
        stderr_args = {}
        if package:
            # pre-created so it stays ours; the container's root has no DAC_OVERRIDE, hence 0666
            (server_dir / "server.stderr").touch()
            (server_dir / "server.stderr").chmod(0o666)
            stderr_args = {"stderr_file": "/trace/server.stderr"}

        canaries = make_canaries(seed)
        canary_dir, canary_mounts = write_canary_files(canaries)
        env = {"CANARY_API_KEY": canaries["env-API_KEY"], **(extra_env or {})}
        mounts = canary_mounts + list(extra_mounts or [])
        docker_args = list(extra_docker_args or [])
        rules_dir = None
        stack = contextlib.ExitStack()
        try:
            if mode == "enforce":
                rules_text = launcher_rules(policy, spec.image, mode="enforce", sidecar=True)
                rules_dir = Path(tempfile.mkdtemp(prefix="tripline-rules-"))  # outside the run dir and /trace
                rules_dir.chmod(0o755)
                rules_file = rules_dir / "rules.txt"
                rules_file.write_text(rules_text)
                rules_file.chmod(0o644)
                (stage / "rules.txt").write_text(rules_text)
                launcher_path = CONTAINER_PATH
                mounts += [(str(ensure_launcher()), CONTAINER_PATH, "ro"),
                           (str(rules_file), "/etc/tripline/rules.txt", "ro")]
                launcher = [CONTAINER_PATH, "--rules", "/etc/tripline/rules.txt", "--"]
            if sidecar:
                sc = stack.enter_context(Sidecar(
                    net_dir, mode="enforce" if mode == "enforce" else "observe",
                    allow_hosts=policy.sidecar_allow_hosts() if mode == "enforce" else None,
                    canaries=canaries, run_id=run_id))
                network = sc.network
                docker_args += ["--dns", sc.ip]
                env.update(sc.env)
            cmd = build_run_command(entry, spec.image, server_dir, network=network, name=cname,
                                    extra_docker_args=docker_args, extra_env=env,
                                    extra_mounts=mounts, launcher=launcher, labels=run_labels,
                                    **stderr_args)
            try:
                result = run_workload(cmd, wl, env=_host_env(), stderr_path=strace_log)
            finally:
                try:
                    _save_strace_log(cname, strace_log)
                finally:
                    subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
        finally:
            stack.close()
            shutil.rmtree(canary_dir, ignore_errors=True)
            if rules_dir:
                shutil.rmtree(rules_dir, ignore_errors=True)

        events = _collect_events(strace_log, sc, launcher_path, server_dir, extra_event_files)
        trace = Trace(server=spec, mode=mode, seed=seed, events=events, workload=result,
                      meta=_run_meta(spec, image_ref, network, sidecar, canaries, result, t0, var))
        # it answered tools/list, so it ran: an empty syscall log means the recording was lost
        if (getattr(result, "tools", None) is not None and not getattr(result, "startup_error", None)
                and not any(e.source == "strace" for e in events)):
            raise NoEventsError(f"the trace of {spec.name} {spec.version} has no file or process events "
                                "although the server ran; refusing to write it")
        if policy is not None:
            _write_findings(policy, trace, stage)
        startup = getattr(result, "startup_error", None)
        if package and startup:
            why = f"server {package.package} {version} failed to start: {startup}"
            tail = _stderr_tail(server_dir / "server.stderr", strace_log)
            why += f"; server stderr: {tail}" if tail else "; the server wrote nothing to stderr"
            if policy is None or not trace.meta["findings"]:
                raise ServerStartError(why)
            trace.meta["startup_error"] = why  # blocked behavior may be why: keep the findings
        trace.dump(str(stage / "trace.json"))
        # Defer SIGINT/SIGTERM during the all-or-nothing swap; a deferred signal is raised
        # right after the swap completed, so `out` never ends up with a mix of two runs.
        _defer_signals()
        try:
            _commit_stage(stage, out)
        finally:
            pending = _release_signals()
        if pending:
            raise KeyboardInterrupt(f"interrupted by signal {pending[0]}")
        return trace, out
    except BaseException as exc:
        # TRIP-16: whatever went wrong (signal or startup failure at any step), remove all
        # containers and networks of this run before re-raising. Signals arriving from now
        # on are ignored by the handler so a second signal cannot abandon the cleanup.
        # Only the call that installed the handlers owns the global cleaning flag, so a
        # worker-thread record() cannot clear it under a main-thread run mid-cleanup.
        if handlers:
            _sig_state["cleaning"] = True
        try:
            _sweep_run_resources(run_id, [cname])
            if isinstance(exc, KeyboardInterrupt):
                dest = _preserve_interrupted(
                    stage, out, spec=spec, mode=mode, seed=seed, var=var, image_ref=image_ref,
                    network=network, sidecar=sidecar, canaries=canaries, result=result, sc=sc,
                    launcher_path=launcher_path, server_dir=stage / "server", strace_log=strace_log,
                    t0=t0, policy=policy, extra_event_files=extra_event_files, log=log)
                if dest is not None:
                    msg = f"tripline: run interrupted; partial output kept at {dest}"
                    print(msg, file=sys.stderr)
                    if log:
                        try:
                            log(msg)
                        except Exception:
                            pass
            else:
                _rmtree_force(stage)
        finally:
            if handlers:
                _sig_state["cleaning"] = False
        if created_out and not isinstance(exc, KeyboardInterrupt):
            # this run created the dir itself and nothing of ours is left in it:
            # remove it again (rmdir only succeeds when empty)
            try:
                os.rmdir(out)
            except OSError:
                pass
        raise
    finally:
        os.close(lock_fd)  # releases the flock
        _restore_signal_handlers(handlers)


def observe(name: str, version: str, **kw) -> tuple[Trace, Path]:
    """Record-only run (see record())."""
    return record(name, version, mode="observe", **kw)
