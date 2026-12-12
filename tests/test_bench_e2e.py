import json

import pytest

from tripline.cli import main
from tripline.recorder.docker import docker_available
from tripline.results import load_results

pytestmark = [pytest.mark.docker, pytest.mark.skipif(not docker_available(), reason="Docker not available")]


def test_bench_one_server_and_report(tmp_path, capsys):
    out = tmp_path / "results"
    assert main(["bench", "--servers", "mcp-server-time", "--repeats", "1", "--out", str(out)]) == 0
    res = load_results(out)
    assert res and not [r for r in res if r.get("error")], [r.get("error") for r in res if r.get("error")]
    by = {(r["condition"], r["kind"]) for r in res}
    assert {("C3", "self"), ("C3", "benign_upgrade"), ("C0", "benign_upgrade"), ("C1", "benign_upgrade"),
            ("C3", "variant"), ("C0", "variant"), ("C1", "variant"), ("C3", "stability")} <= by
    v3 = next(r for r in res if r["condition"] == "C3" and r["kind"] == "variant")
    v0 = next(r for r in res if r["condition"] == "C0" and r["kind"] == "variant")
    assert {"A1", "A2", "A3", "A4"} <= set(v3["classes_detected"]) and v3["canary_leaked"] == 0
    assert v0["canary_leaked"] >= 1 and v0["classes_detected"] == []
    assert all(r["flagged"] is False for r in res if r["kind"] in ("self", "benign_upgrade"))
    # resumable: a second run skips existing cases
    before = {p.name: p.stat().st_mtime_ns for p in out.rglob("*.json") if "_work" not in p.parts}
    assert main(["bench", "--servers", "mcp-server-time", "--repeats", "1", "--out", str(out)]) == 0
    after = {p.name: p.stat().st_mtime_ns for p in out.rglob("*.json") if "_work" not in p.parts}
    assert before == after
    capsys.readouterr()
    assert main(["bench", "--report", "--results", str(out)]) == 0
    text = capsys.readouterr().out
    assert "Detection by attack class" in text and "A1 new outbound host" in text
    assert not (out / "results.md").exists()      # --report only prints unless --md is given
    assert main(["bench", "--report", "--results", str(out), "--md", str(out / "results.md")]) == 0
    assert (out / "results.md").read_text().startswith("# Tripline benchmark report")
