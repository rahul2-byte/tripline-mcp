"""Regression guard from the cross-model review: the traced server process has no capabilities
and cannot reach the sidecar log through its /trace mount."""
import dataclasses
import subprocess

import pytest

from tripline.catalog import get_entry
from tripline.recorder import docker as d

IMAGE = "tripline/srv-mcp-server-time:2026.12.5"

pytestmark = pytest.mark.docker


def _image_ok() -> bool:
    if not d.docker_available():
        return False
    return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0


@pytest.mark.skipif(not _image_ok(), reason="docker or server image unavailable")
def test_server_has_no_caps_and_no_path_to_sidecar_log(tmp_path):
    (tmp_path / "server").mkdir()
    net = tmp_path / "net"
    net.mkdir()
    (net / "net.jsonl").write_text("ORIG\n")
    probe = ("grep -E '^Cap(Prm|Eff)' /proc/self/status; "
             "echo FORGED > /trace/../net/net.jsonl 2>/dev/null && echo WROTE || echo NOWRITE")
    e = dataclasses.replace(get_entry("mcp-server-time"), command=["/bin/sh", "-c", probe])
    cmd = d.build_run_command(e, IMAGE, tmp_path / "server")
    out = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=120).stdout
    assert "CapPrm:\t0000000000000000" in out and "CapEff:\t0000000000000000" in out, out
    assert "NOWRITE" in out, out
    assert (net / "net.jsonl").read_text() == "ORIG\n"
