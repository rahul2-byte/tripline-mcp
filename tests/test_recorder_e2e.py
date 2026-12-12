import pytest

from tripline.recorder.docker import docker_available
from tripline.recorder.run import observe
from tripline.schema import Trace, summarize

pytestmark = [pytest.mark.docker,
              pytest.mark.skipif(not docker_available(), reason="Docker not available")]


def test_observe_time_server_is_stable(tmp_path):
    summaries = []
    for i in range(3):
        _, out = observe("mcp-server-time", "2026.12.5", out_dir=tmp_path / f"r{i}", seed=0)
        t = Trace.load(str(out / "trace.json"))
        assert t.workload.passed == t.workload.total > 0
        kinds = {e.kind for e in t.events}
        assert {"file_open", "exec", "env_read"} <= kinds
        assert any(e.source == "shim-python" for e in t.events if e.kind == "env_read")
        assert t.server.image_digest and t.meta["tool_versions"]["strace"]
        # recorder's own artifacts must not leak into the trace
        assert not any(e.attrs.get("path", "").startswith(("/trace", "/tripline-shims")) for e in t.events)
        summaries.append(summarize(t.events).to_dict())
    assert summaries[0] == summaries[1] == summaries[2]


def test_observe_fetch_through_sidecar(tmp_path):
    trace, out = observe("mcp-server-fetch", "2026.12.11", out_dir=tmp_path / "f", seed=1)
    assert trace.workload.passed == trace.workload.total == 1
    s = summarize(trace.events)
    assert "example.com:80" in s.hosts
    assert trace.meta["canary_ids"] == ["env-API_KEY", "file-dotenv", "file-ssh"]
    assert "tlcanary" not in (out / "trace.json").read_text()  # ids only, never values
    assert not s.canary_hits
