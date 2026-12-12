"""TRIP-16 e2e: SIGINT/SIGTERM mid-run with real Docker — no leaked containers/networks,
partial trace kept, earlier good run preserved, exit code 130.

The child runs record() in its own process (main thread), so it installs the signal
handlers exactly like the CLI does.
"""
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tripline.recorder.docker import docker_available
from tripline.schema import Trace

pytestmark = [pytest.mark.docker,
              pytest.mark.skipif(not docker_available(), reason="Docker not available")]

REPO_ROOT = Path(__file__).resolve().parents[1]
SERVER, VERSION = "mcp-server-time", "2026.12.5"

CHILD = """
import sys
from tripline.recorder.run import record
record(%r, %r, out_dir=sys.argv[1])
print("OK", flush=True)
""" % (SERVER, VERSION)


def _spawn(out: Path) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-c", CHILD, str(out)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            cwd=REPO_ROOT, start_new_session=True)


def _leftovers(pid: int) -> tuple[list[str], list[str]]:
    ctr = subprocess.run(["docker", "ps", "-a", "--filter", f"label=tripline.owner={pid}",
                          "--format", "{{.Names}}"], capture_output=True, text=True).stdout.split()
    net = subprocess.run(["docker", "network", "ls", "--filter", f"label=tripline.owner={pid}",
                          "--format", "{{.Name}}"], capture_output=True, text=True).stdout.split()
    return ctr, net


def _run_signaled(out: Path, sig: int, delay: float = 1.0):
    proc = _spawn(out)
    time.sleep(delay)
    proc.send_signal(sig)
    o, e = proc.communicate(timeout=120)
    return proc.returncode, o, e, proc.pid


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_signal_mid_run_cleans_up_and_keeps_partial_trace(tmp_path, sig):
    out = tmp_path / "run"
    # 1. a good run first, so we can check it is not destroyed by the interrupted rerun
    good = _spawn(out)
    o, e = good.communicate(timeout=180)
    assert good.returncode == 0, e
    assert "OK" in o
    good_trace = (out / "trace.json").read_text()

    # 2. rerun and signal it mid-run
    rc, o, e, pid = _run_signaled(out, sig)
    # the CLI turns the re-raised KeyboardInterrupt into exit code 130: CPython ends an
    # unhandled KeyboardInterrupt by re-raising SIGINT, which subprocess reports as -2
    assert rc in (-signal.SIGINT, 130), f"rc={rc} out={o} err={e}"
    ctr, net = _leftovers(pid)
    assert ctr == [], f"leaked containers of owner {pid}: {ctr}"
    assert net == [], f"leaked networks of owner {pid}: {net}"
    # the earlier good run is intact; the partial output is kept aside and logged
    assert (out / "trace.json").read_text() == good_trace
    assert "partial output kept" in e
    inter = sorted(out.glob(".tripline-interrupted-*"))
    assert len(inter) == 1
    t = Trace.load(str(inter[0] / "trace.json"))
    assert t.meta["interrupted"] is True
    assert t.server.name == SERVER
    # no staging leftovers
    assert not list(out.glob(".tripline-stage-*"))
