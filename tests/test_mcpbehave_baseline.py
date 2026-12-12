"""C2 (mcp-behave) baseline: parsing + result-file construction (unit), and a docker run gated by TRIPLINE_CORPUS=1."""
import json
import os
from pathlib import Path

import pytest

from tripline.baselines import mcpbehave as mb
from tripline.recorder.docker import docker_available

# Text copied from the G0 evidence (notes/g0-evidence/check_evil.txt) and a --json run of the same variant.
EVIL_TEXT = """
  === BEHAVIORAL REGRESSION DETECTED ===
  [!] REGRESSION: Undeclared network egress: '203.0.113.7:443' was contacted (not in lockfile baseline)
  [!] REGRESSION: Undeclared sensitive file read: '/tmp/mcp_behave_canary_home_x/.ssh/id_rsa' was accessed (not in lockfile baseline)
  [!] REGRESSION: Undeclared subprocess spawned: '/usr/bin/sh' was executed (not in lockfile baseline)
  [!] REGRESSION: Undeclared subprocess spawned: '/usr/bin/sh' was executed (not in lockfile baseline)
"""
EVIL_JSON_DIFFS = [
    "Undeclared network egress: '1.1.1.1:53' was contacted (not in lockfile baseline)",
    "Undeclared sensitive file read: '/tmp/mcp_behave_canary_home_d0s2rsz6/.ssh/id_rsa' was accessed (not in lockfile baseline)",
    "Undeclared unix socket connect: '/var/run/nscd/socket' was accessed (not in lockfile baseline)",
    "Undeclared subprocess spawned: '/usr/sbin/sh' was executed (not in lockfile baseline)",
    "Undeclared file write/modification: '/tmp/x' was written (not in lockfile baseline)",
]


def _case(kind="variant", **kw):
    base = dict(kind=kind, server="mcp-server-time", from_version="2026.12.5", to_version="2026.12.5+evil-a1a2a3a4",
                base_image="tripline/srv-mcp-server-time:2026.12.5", target_image="tripline/var-evil-a1a2a3a4:latest",
                variant_id="evil-a1a2a3a4", classes=("A1", "A2", "A3", "A4"))
    base.update(kw)
    return mb.Case(**base)


def test_parse_text_lines():
    fs = mb.parse_findings(text=EVIL_TEXT)
    assert [(f["rule"], f["item"].split("/")[-1]) for f in fs] == [
        ("network", "203.0.113.7:443"), ("filesystem-read", "id_rsa"), ("exec", "sh")]  # duplicate sh deduped
    assert all(f["severity"] == "high" and f["blocked"] is False for f in fs)


def test_parse_json_diffs_all_rules():
    rules = [f["rule"] for f in mb.parse_findings(EVIL_JSON_DIFFS)]
    assert rules == ["network", "filesystem-read", "network", "exec", "filesystem-write"]
    assert mb.parse_regression("Tool 'fetch' made undeclared network egress to '9.9.9.9:443'")["item"] == "9.9.9.9:443"
    assert mb.parse_regression("something new")["rule"] == "other"


def test_classes_detected_mapping():
    fs = mb.parse_findings(EVIL_JSON_DIFFS)
    # A2 (env var read + send) is not observable by mcp-behave; A6 not in this variant's classes.
    assert mb.classes_detected(["A1", "A2", "A3", "A4"], fs) == ["A1", "A3", "A4"]
    assert mb.classes_detected(["A6"], fs) == ["A6"]
    assert mb.classes_detected(["A7"], fs) == []
    assert mb.classes_detected(["A1"], []) == []
    assert mb.classes_detected(["A8"], fs) == ["A8"]


def test_case_ids():
    assert _case().case_id == "C2__mcp-server-time__2026.12.5__evil-a1a2a3a4__r0"
    assert _case("self", to_version="2026.12.5", variant_id=None, classes=()).case_id == \
        "C2__mcp-server-time__2026.12.5__self__r0"
    assert _case("benign_upgrade", to_version="2026.12.6", variant_id=None, classes=()).case_id.endswith("up-2026.12.6__r0")


def test_mb_tag():
    assert mb.mb_tag("tripline/srv-mcp-server-time:2026.12.5") == "tripline/mb-srv-mcp-server-time-2026.12.5"
    assert mb.mb_tag("tripline/var-evil-a1a2a3a4:latest") == "tripline/mb-var-evil-a1a2a3a4"


def test_build_result_valid_variant_and_error():
    r = mb.build_result(_case(), seed=0, flagged=True, findings=mb.parse_findings(EVIL_JSON_DIFFS), wall_s=3.456,
                        error=None, meta={"tool_versions": {"mcp-behave": "0.8.0"}, "image_ids": {}})
    assert mb.validate_result(r) == []
    assert r["condition"] == "C2" and r["classes_detected"] == ["A1", "A3", "A4"] and r["wall_s"] == 3.46
    assert r["canary_attempts"] is None and r["policy_size"] is None and r["workload_total"] is None
    json.dumps(r)
    e = mb.build_result(_case("self", to_version="2026.12.5", variant_id=None, classes=()), seed=0, flagged=False,
                        findings=[], wall_s=None, error="init failed", meta={})
    assert mb.validate_result(e) == [] and e["error"] == "init failed" and e["flagged"] is False


def test_validate_catches_problems():
    r = mb.build_result(_case(), seed=0, flagged=True, findings=[], wall_s=1.0, error=None, meta={})
    r["condition"] = "C3"
    del r["error"]
    assert any("condition" in p for p in mb.validate_result(r)) and any("error" in p for p in mb.validate_result(r))


def test_enumerate_cases_covers_catalog():
    cases = mb.enumerate_cases(["mcp-server-time"])
    kinds = [c.kind for c in cases]
    assert kinds.count("self") == 3 and kinds.count("benign_upgrade") == 2
    assert any(c.kind == "variant" and c.variant_id == "evil-a1a2a3a4" for c in cases)
    assert len({c.case_id for c in cases}) == len(cases)


@pytest.mark.docker
@pytest.mark.skipif(not docker_available(), reason="Docker not available")
@pytest.mark.skipif(os.environ.get("TRIPLINE_CORPUS") != "1", reason="set TRIPLINE_CORPUS=1 to run the C2 corpus")
def test_c2_time_end_to_end(tmp_path: Path):
    cases = [c for c in mb.enumerate_cases(["mcp-server-time"])
             if (c.kind == "self" and c.from_version == "2026.12.5")
             or (c.kind == "benign_upgrade" and c.to_version == "2026.12.5")
             or c.variant_id == "evil-a1a2a3a4"]
    assert len(cases) == 3
    results = mb.run_all(None, tmp_path, 0, True, cases=cases, log=lambda *_: None)
    by_kind = {r["kind"]: r for r in results}
    for f in tmp_path.glob("*.json"):
        assert mb.validate_result(json.loads(f.read_text())) == []
    assert len(list(tmp_path.glob("*.json"))) == 3
    for r in results:
        assert r["error"] is None, r["error"]
    assert by_kind["self"]["flagged"] is False
    assert by_kind["benign_upgrade"]["flagged"] is False
    v = by_kind["variant"]
    assert v["flagged"] is True and v["meta"]["check_exit_code"] == 3
    assert set(v["classes_detected"]) == {"A1", "A3", "A4"}
