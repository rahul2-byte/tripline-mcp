"""Host-side lifecycle of the network sidecar (see docs/NETWORK.md)."""
from __future__ import annotations

import hashlib
import json
import os
import random
import secrets
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parent          # src/tripline
_DOCKERFILE = _ROOT.parents[1] / "docker" / "sidecar" / "Dockerfile"
_SRC = _ROOT / "netsidecar"


class SidecarError(RuntimeError):
    pass


def _docker(*args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    p = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise SidecarError(f"docker {' '.join(args[:2])} failed: {p.stderr.strip() or p.stdout.strip()}")
    return p


def docker_available() -> bool:
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _src_hash() -> str:
    h = hashlib.sha256(_DOCKERFILE.read_bytes())
    for f in sorted(_SRC.glob("*.py")):
        h.update(f.name.encode())
        h.update(f.read_bytes())
    return h.hexdigest()[:16]


def ensure_image() -> str:
    """Build the sidecar image if missing; return its tag. The tag contains the source hash, so
    checkouts/worktrees with different sources never overwrite each other's image (TRIP-9)."""
    want = _src_hash()
    tag = f"tripline/sidecar:{want}"
    if _docker("image", "inspect", tag, check=False).returncode == 0:
        return tag
    for attempt in (1, 2):   # a concurrent build of the same tag may win the race
        p = _docker("build", "-q", "-t", tag, "--label", f"tripline.src={want}",
                    "-f", str(_DOCKERFILE), str(_ROOT), check=False, timeout=600)
        if p.returncode == 0 or _docker("image", "inspect", tag, check=False).returncode == 0:
            return tag
        time.sleep(2)
    raise SidecarError(f"sidecar image build failed: {p.stderr.strip()[-600:] or p.stdout.strip()[-600:]}")


class Sidecar:
    """Context manager: internal Docker network + sidecar container.

    The server container must be started with `docker_args` and `env`; it then has no route
    except to the sidecar.
    """

    def __init__(self, run_dir: Path, mode: str = "observe", allow_hosts: list[str] | None = None,
                 canaries: dict[str, str] | None = None, forward: bool = False,
                 run_id: str | None = None):
        if mode not in ("observe", "enforce"):
            raise ValueError(f"bad mode {mode!r}")
        self.run_dir = Path(run_dir).resolve()
        self.mode = mode
        self.allow_hosts = list(allow_hosts or [])
        self.canaries = dict(canaries or {})
        self.forward = forward
        tag = secrets.token_hex(4)
        self.network = f"tripline-{tag}"
        self.container = f"tripline-sidecar-{tag}"
        self.ip: str | None = None
        self._image = ""
        self._cfg_dir: str | None = None
        # TRIP-16: every resource we create is labelled (owner pid + pid namespace + boot id,
        # plus a run id), so a run (or remove_stale()) can find exactly its own
        # containers/networks, even if it dies mid-startup.
        from .cleanup import base_labels
        self.labels = base_labels()
        if run_id:
            self.labels.append(f"tripline.run={run_id}")

    @property
    def events_path(self) -> Path:
        return self.run_dir / "net.jsonl"

    @property
    def docker_args(self) -> list[str]:
        return ["--network", self.network, "--dns", str(self.ip)]

    @property
    def env(self) -> dict[str, str]:
        url = f"http://{self.ip}:8080"
        return {"HTTP_PROXY": url, "HTTPS_PROXY": url, "http_proxy": url, "https_proxy": url,
                "NO_PROXY": "", "no_proxy": ""}

    def __enter__(self) -> "Sidecar":
        try:
            self._start()
        except BaseException:
            self._cleanup()
            raise
        return self

    def __exit__(self, *exc) -> None:
        self._cleanup()

    def _create_network(self) -> None:
        last = ""
        for _ in range(12):
            a, b = random.randint(100, 250), random.randint(0, 255)
            args = ["network", "create", "--internal", "--subnet", f"10.{a}.{b}.0/24"]
            for l in self.labels:
                args += ["--label", l]
            args.append(self.network)
            p = _docker(*args, check=False)
            if p.returncode == 0:
                self.ip = f"10.{a}.{b}.2"
                return
            last = p.stderr.strip()
        raise SidecarError(f"could not create internal network: {last}")

    def _start(self) -> None:
        if not shutil.which("docker"):
            raise SidecarError("docker not found")
        self._image = ensure_image()
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.events_path.touch()
        self._create_network()
        # Config lives outside run_dir: it holds canary values and the server may see run_dir.
        self._cfg_dir = tempfile.mkdtemp(prefix="tripline-cfg-")
        cfg_path = Path(self._cfg_dir) / "config.json"
        cfg_path.write_text(json.dumps({
            "mode": self.mode, "allow_hosts": self.allow_hosts, "canaries": self.canaries,
            "forward": self.forward, "sidecar_ip": self.ip}))
        os.chmod(cfg_path, 0o644)
        os.chmod(self._cfg_dir, 0o755)
        args = ["create", "--name", self.container]
        for l in self.labels:
            args += ["--label", l]
        args += ["--network", self.network, "--ip", str(self.ip),
                 "--user", f"{os.getuid()}:{os.getgid()}",
                 "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                 "--sysctl", "net.ipv4.ip_unprivileged_port_start=0",
                 "--read-only", "--tmpfs", "/tmp", "--pids-limit", "256", "--memory", "256m",
                 "-v", f"{cfg_path}:/etc/tripline/config.json:ro",
                 "-v", f"{self.run_dir}:/trace", self._image]
        _docker(*args)
        if self.forward:  # only the sidecar gets egress
            _docker("network", "connect", "bridge", self.container)
        _docker("start", self.container)
        self._wait_ready()

    def _wait_ready(self, timeout: float = 30.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            logs = _docker("logs", self.container, check=False)
            if "tripline-sidecar ready" in logs.stdout + logs.stderr:
                return
            st = _docker("inspect", "--format", "{{.State.Running}}", self.container, check=False)
            if st.stdout.strip() != "true":
                raise SidecarError(f"sidecar exited: {logs.stdout}{logs.stderr}")
            time.sleep(0.2)
        raise SidecarError("sidecar not ready in time")

    def _cleanup(self) -> None:
        # Remove by name unconditionally: the names are unique to this Sidecar instance and
        # only ever refer to resources we created, so this also covers the window where a
        # signal interrupted the `docker create`/`network create` call after the daemon had
        # already created the resource but before any flag could be set (TRIP-16). A failed
        # rm on a name that was never created is a harmless no-op (check=False).
        # A timeout/error from one docker call must not skip the remaining cleanup, leak
        # the canary config dir, or (on the success path) make record() discard a finished
        # run's staged output: each call is guarded and the config dir is removed in finally.
        try:
            for args in (("rm", "-f", self.container), ("network", "rm", self.network)):
                try:
                    _docker(*args, check=False)
                except (OSError, subprocess.SubprocessError):
                    pass  # never let one failing call skip the rest of the cleanup
        finally:
            if self._cfg_dir:
                shutil.rmtree(self._cfg_dir, ignore_errors=True)
                self._cfg_dir = None
