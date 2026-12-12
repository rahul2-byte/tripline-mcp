"""Docker plumbing: image build and the locked-down `docker run` command line."""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from ..catalog import CatalogEntry, get_entry, image_tag

REPO_ROOT = Path(__file__).resolve().parents[3]
SHIMS_DIR = Path(__file__).resolve().parent / "shims"
DOCKERFILES = REPO_ROOT / "docker" / "server"

# -y prints fd paths, so relative opens resolve exactly. -qq hides exit/attach noise.
STRACE_ARGS = ["-f", "-qq", "-y", "-s", "256", "-e", "trace=openat,open,creat,execve,connect"]

SERVER_HOME = "/home/tlsrv"  # not /tmp: the canary files live under it, and /tmp needs broad read grants

# Entry wrapper, run as container root (caps: SYS_PTRACE, SETUID, SETGID only). strace writes its
# log into a root-only dir the server uid cannot touch, runs the server as an unprivileged uid
# (`strace -u`), and the wrapper copies the log to the container's stderr when the server exits.
# The server's own stderr goes to a separate file, so nothing it does can reach the host-captured stderr
# channel. That file is a throwaway, except for package servers: there it is in /trace (untrusted, like
# env.jsonl) so it can be shown when the server fails to start.
# A server that does not exit on a closed stdin never reaches that copy, so run.py also reads the log
# out of the stopped container.
# Args: uid gid stderr-file <launcher...> <server command...>
ENTRY_SCRIPT = r"""
uid=$1; gid=$2; err=$3; shift 3
echo "tlsrv:x:$uid:$gid::/tmp:/bin/false" >> /etc/passwd || exit 97
mkdir -p -m 777 /home/tlsrv; chmod 777 /home/tlsrv
mkdir -m 700 /tl-trace || exit 97
strace -u tlsrv %s -o /tl-trace/strace.log -- "$@" 2>"$err"
rc=$?
cat /tl-trace/strace.log >&2
exit $rc
""" % " ".join(STRACE_ARGS)

# Server runs as this uid: the host uid (so it can write the mounted /trace for the env shim), but never 0.
def server_uid() -> int:
    return os.getuid() or 65534


def docker_available() -> bool:
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def image_id(tag: str) -> str | None:
    p = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", tag],
                       capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else None


_BUILD_TAIL = 64 * 1024


def _build(cmd: list[str], output: dict) -> subprocess.CompletedProcess:
    """Run docker build. Captured output goes through a temporary file and only its last 64 KB is
    kept, so a package that prints without end cannot fill memory."""
    if output.get("stdout") is not subprocess.PIPE:
        return subprocess.run(cmd, stderr=subprocess.STDOUT, **output)
    with tempfile.TemporaryFile() as f:
        p = subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT)
        f.seek(max(0, f.seek(0, 2) - _BUILD_TAIL))
        p.stdout = f.read().decode("utf-8", "replace")
    return p


def ensure_image(name: str, version: str, log=None, entry: CatalogEntry | None = None) -> str:
    """Build tripline/srv-<name>:<version> if missing; return the image ID.
    `entry` is the spec of a server that is not in the catalog."""
    tag = image_tag(name, version)
    existing = image_id(tag)
    if existing:
        return existing
    e = entry or get_entry(name)
    dockerfile = DOCKERFILES / f"Dockerfile.{e.runtime}"
    cmd = ["docker", "build", "-f", str(dockerfile), "--build-arg", f"PKG={e.package}",
           "--build-arg", f"VERSION={version}", "--build-arg", f"UNTRUSTED={int(entry is not None)}",
           "-t", tag, str(DOCKERFILES)]
    # For a user's own package, keep the output: "no such version" is in there.
    capture = entry is not None and log is None
    output = ({"stdout": subprocess.PIPE, "text": True, "errors": "replace"} if capture
              else {"stdout": log or subprocess.DEVNULL})
    p = _build(cmd, output)
    if capture and p.returncode != 0 and e.runtime == "python" and "No matching distribution" in p.stdout:
        # pip 25 does not say why; usually Requires-Python >=3.13 (a mistyped version costs one rebuild)
        cmd[-1:-1] = ["--build-arg", "PYTHON=3.13"]
        p = _build(cmd, output)
    if p.returncode != 0:
        why = ""
        if capture:
            text = re.sub(r"\x1b\[[0-9;]*m", "", p.stdout)  # pip colours its errors
            lines = [l for l in text.splitlines() if re.search(r"ERROR:|npm (error|ERR)", l)]
            why = "; " + " | ".join(l[:200] for l in lines[:4]) if lines else ""
        raise RuntimeError(f"docker build failed for {tag} (rc={p.returncode}){why}; cmd: {' '.join(cmd)}")
    iid = image_id(tag)
    assert iid, "image missing after build"
    return iid


# Print the executables of one installed package as a JSON list. The package name is argv[1].
_NODE_BINS = r"""
const name = process.argv[1];
const bin = require("/opt/srv/lib/node_modules/" + name + "/package.json").bin;
const names = !bin ? [] : typeof bin === "string" ? [name.split("/").pop()] : Object.keys(bin);
console.log(JSON.stringify(names));
"""
_PYTHON_BINS = r"""
import json, sys
from importlib.metadata import distribution
d = distribution(sys.argv[1])
names = {e.name for e in d.entry_points if e.group == "console_scripts"}
# wheels that ship a script or binary directly (no entry point)
names |= {f.name for f in d.files or [] if f.parent.name == "bin" and f.parts[0] == ".."}
print(json.dumps(sorted(names)))
"""


def list_bins(image: str, entry: CatalogEntry) -> list[str]:
    """Executable names the installed package provides in /opt/srv/bin."""
    probe = (["node", "-e", _NODE_BINS] if entry.runtime == "node"
             else ["/opt/srv/bin/python", "-c", _PYTHON_BINS])
    cmd = ["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", "--read-only", "--user", "65534:65534",
           "--entrypoint", probe[0], image, *probe[1:], entry.package]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    try:
        names = json.loads(p.stdout.strip().splitlines()[-1])
        assert p.returncode == 0 and isinstance(names, list)
    except (ValueError, IndexError, AssertionError):
        last = (p.stderr.strip().splitlines() or [f"rc={p.returncode}"])[-1]
        raise RuntimeError(f"cannot read the executables of {entry.package}: {last[:300]}") from None
    # the names come from the package: accept plain file names only
    return [n for n in names if isinstance(n, str) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", n)]


def runtime_env(entry: CatalogEntry) -> dict[str, str]:
    env = {"HOME": SERVER_HOME, "TZ": "UTC"}
    if entry.runtime == "python":
        env["PYTHONPATH"] = "/tripline-shims"
        env["PYTHONDONTWRITEBYTECODE"] = "1"  # no random-named .pyc temp files in the trace
    else:
        env["NODE_OPTIONS"] = "--require /tripline-shims/node_env.js"
    return env


def build_run_command(entry: CatalogEntry, image: str, trace_dir: Path, *,
                      network: str = "none",
                      extra_docker_args: list[str] | None = None,
                      extra_env: dict[str, str] | None = None,
                      extra_mounts: list[tuple[str, str, str]] | None = None,
                      launcher: list[str] | None = None,
                      name: str | None = None,
                      labels: list[str] | None = None,
                      stderr_file: str = "/tmp/server.stderr") -> list[str]:
    """The one place that decides how an untrusted server container is started.

    Rules: caps dropped except SYS_PTRACE/SETUID/SETGID (strace as root, server as another uid),
    no-new-privileges, `--network none` by default (callers with a sidecar pass its network here,
    not in extra_docker_args), only /trace (rw, env shim only), the shims (ro) and `extra_mounts`
    (host, container, "ro"|"rw") mounted. Never mount the host home, the docker socket or the project dir.
    `launcher` is a command prefix placed between strace and the server command (Landlock hook).
    `labels` are Docker labels (TRIP-16: tripline=1, tripline.owner=<pid>, tripline.run=<id>).
    """
    env = {**runtime_env(entry), **(extra_env or {})}
    # no --rm: a stopped container still holds the strace log (run.py saves it, then removes the container)
    cmd = ["docker", "run", "-i"]
    if name:
        cmd += ["--name", name]
    for l in labels or []:
        cmd += ["--label", l]
    cmd += ["--user", "0:0",
            "--cap-drop", "ALL", "--cap-add", "SYS_PTRACE", "--cap-add", "SETUID", "--cap-add", "SETGID",
            "--security-opt", "no-new-privileges",
            "--pids-limit", "512", "--memory", "1g",
            "--network", network,
            "-v", f"{Path(trace_dir).resolve()}:/trace",
            "-v", f"{SHIMS_DIR}:/tripline-shims:ro"]
    for host, ctr, mode in extra_mounts or []:
        cmd += ["-v", f"{host}:{ctr}:{mode}"]
    for k, v in sorted(env.items()):
        cmd += ["-e", f"{k}={v}"]
    cmd += list(extra_docker_args or [])
    cmd += [image, "sh", "-c", ENTRY_SCRIPT, "tripline-entry", str(server_uid()), str(os.getgid() or 65534),
            stderr_file, *(launcher or []), *entry.command]
    return cmd


def tool_versions(image: str) -> dict[str, str]:
    out = {}
    p = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                       capture_output=True, text=True)
    out["docker"] = p.stdout.strip()
    p = subprocess.run(["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
                        image, "strace", "-V"], capture_output=True, text=True)
    out["strace"] = (p.stdout.splitlines() or [""])[0].strip()
    return out
