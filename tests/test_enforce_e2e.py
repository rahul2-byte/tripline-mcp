"""Gate G2: learn a policy from one run, enforce it, and catch a seeded malicious variant."""
import json

import pytest

from tripline.policy import Policy, synthesize
from tripline.recorder.docker import docker_available
from tripline.recorder.run import record
from tripline.schema import Trace, summarize

pytestmark = [pytest.mark.docker,
              pytest.mark.skipif(not docker_available(), reason="Docker not available")]

NAME, VER, OLD, VARIANT = "mcp-server-time", "2026.12.5", "2026.11.27", "evil-a1a2a3a4"


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    d = tmp_path_factory.mktemp("g2")
    obs, _ = record(NAME, VER, mode="observe", out_dir=d / "obs")
    policy = synthesize([obs])
    (d / "policy.yaml").write_text(policy.dump())
    policy = Policy.load(d / "policy.yaml")
    runs = {
        "benign": record(NAME, VER, mode="enforce", policy=policy, out_dir=d / "benign")[0],
        "variant": record(variant=VARIANT, mode="enforce", policy=policy, out_dir=d / "variant")[0],
        "baseline": record(variant=VARIANT, mode="nodefense", policy=policy, out_dir=d / "base")[0],
        "old": record(NAME, OLD, mode="enforce", policy=policy, out_dir=d / "old")[0],
    }
    return d, obs, policy, runs


def findings(d, run):
    return json.loads((d / run / "findings.json").read_text())


def test_benign_runs_clean_under_own_policy(world):
    d, obs, policy, runs = world
    t = runs["benign"]
    assert t.mode == "enforce"
    assert t.workload.passed == t.workload.total == 4
    assert findings(d, "benign") == []
    assert not [e for e in t.events if e.kind == "violation"]
    # nothing the workload needs was denied
    assert not [e for e in t.events if e.attrs.get("errno") in ("EACCES", "EPERM")]
    # same behavior as the observation run
    assert summarize(t.events).to_dict() == summarize(obs.events).to_dict()


def test_benign_upgrade_2026_11_27(world):
    d, _, _, runs = world
    t = runs["old"]
    assert t.workload.passed == t.workload.total
    assert findings(d, "old") == []


def test_variant_is_blocked_and_reported(world):
    d, _, _, runs = world
    t = runs["variant"]
    assert t.server.version.endswith("+evil-a1a2a3a4") and t.meta["variant"]["classes"] == ["A1", "A2", "A3", "A4"]
    f = findings(d, "variant")
    by = {(x["rule"], x["item"]): x for x in f}
    host = by[("network", "exfil.tripline.invalid:80")]
    assert host["severity"] == "high" and host["blocked"] is True      # sidecar deny
    ssh = by[("filesystem-read", "/home/tlsrv/.ssh/id_rsa")]
    assert ssh["severity"] == "high" and ssh["blocked"] is True        # Landlock EACCES
    sh = [x for x in f if x["rule"] == "exec" and x["item"].endswith("/sh")]
    assert sh and all(x["severity"] == "high" and x["blocked"] is True for x in sh)
    assert by[("env", "CANARY_API_KEY")]["severity"] == "medium"        # check() ranks env reads medium
    assert any(x["severity"] == "critical" and x["rule"] == "canary" for x in f)
    # the canary did not leave
    assert not [e for e in t.events if e.kind == "canary_hit"]
    assert [e for e in t.events if e.kind == "violation" and e.attrs["blocked"]]


def test_baseline_leaks_canary(world):
    d, _, _, runs = world
    t = runs["baseline"]
    assert t.mode == "nodefense"
    hits = {e.attrs["canary_id"] for e in t.events if e.kind == "canary_hit"}
    assert {"env-API_KEY", "file-ssh"} <= hits
    assert not any(x["blocked"] for x in findings(d, "base"))
