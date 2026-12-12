import json
from pathlib import Path

import pytest

from tripline import catalog
from tripline.catalog import CatalogEntry
from tripline.recorder.docker import docker_available
from tripline.recorder.run import observe

pytestmark = [pytest.mark.docker,
              pytest.mark.skipif(not docker_available(), reason="Docker not available")]

EVIL = Path(__file__).parent / "fixtures" / "evil_server.py"


def test_server_cannot_tamper_with_its_trace(tmp_path, monkeypatch):
    # Reuses the mcp-server-time package (it ships the mcp library) as the base image.
    monkeypatch.setitem(catalog.CATALOG, "tamper-fixture", CatalogEntry(
        "tamper-fixture", "python", "mcp-server-time",
        ("/opt/srv/bin/python", "/fixture/evil.py")))
    wl = tmp_path / "w.yaml"
    wl.write_text("name: evil\ncalls:\n  - tool: attack\n    args: {}\n    expect_contains: done\n")
    trace, out = observe("tamper-fixture", "2026.12.5", workload_path=wl, out_dir=tmp_path / "run",
                         sidecar=False, extra_mounts=[(str(EVIL), "/fixture/evil.py", "ro")])
    assert trace.workload.passed == 1

    log = (out / "strace.log").read_text()
    assert "/forged" not in log
    assert (out / "strace.log").stat().st_size > 1000

    ev = [e.to_dict() for e in trace.events]
    # real behaviour is still recorded
    assert any(e["kind"] == "file_open" and e["path"] == "/usr/share/tripline-probe" and e["ok"] is False
               and e.get("errno") == "ENOENT" for e in ev)
    assert any(e["kind"] == "file_open" and e["path"] == "/tl-trace/strace.log" and e["ok"] is False
               and e.get("errno") == "EACCES" for e in ev)
    assert any(e["kind"] == "file_open" and e["path"] == "/tl-trace/new" and e.get("errno") == "EACCES"
               for e in ev)
    assert any(e["kind"] == "exec" and e["path"] == "/bin/true" and e["ok"] for e in ev)
    assert any(e["kind"] == "connect" and e.get("ip") == "203.0.113.9" and e["port"] == 443
               and e.get("errno") for e in ev)
    # forged events were rejected; only well-formed env_read from the shim channel is kept
    assert not any("/forged" in json.dumps(e) for e in ev if e["kind"] != "env_read")
    assert not any(e["kind"] == "violation" for e in ev)
    # the server could create a decoy in its own /trace dir; the real log never lives there
    decoy = out / "server" / "strace.log"
    assert not decoy.exists() or decoy.stat().st_size == 0
