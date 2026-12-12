"""CLI contract: exit codes, --fail-on thresholds, --json output, cleanup, bench --report."""
import json
import sys
import types

import pytest
import yaml

from tripline import cli
from tripline.policy import Finding
from tripline.schema import Event, ServerSpec, Trace, WorkloadResult


def _trace(passed=2, total=2):
    calls = [{"tool": "t", "args": {}, "ok": True} for _ in range(passed)]
    calls += [{"tool": "t", "args": {}, "ok": False} for _ in range(total - passed)]
    server = ServerSpec(name="mcp-server-time", version="1", image="img", command=["python", "srv.py"])
    return Trace(server=server, mode="enforce", seed=0,
                 workload=WorkloadResult(name="w", calls=calls),
                 meta={"timings": {"wall_s": 0.1}})


def _finding(sev, item="evil.invalid:80"):
    return Finding(rank=1, severity=sev, rule="network", item=item, evidence=["e"], blocked=False, note="n")


def _fake_record(monkeypatch, tmp_path, findings, passed=2, total=2):
    def record(*args, **kwargs):
        out = tmp_path / "run"
        out.mkdir(exist_ok=True)
        if findings is not None:
            (out / "findings.json").write_text(
                json.dumps([f.__dict__ for f in findings]) + "\n", encoding="utf-8")
        return _trace(passed=passed, total=total), out

    monkeypatch.setattr("tripline.recorder.run.record", record)


def _policy(tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text("policy_version: 1\nserver:\n  name: mcp-server-time\n  version: '1'\n", encoding="utf-8")
    return str(p)


# --- exit-code contract for run -------------------------------------------------

def test_run_exit_0_clean(tmp_path, monkeypatch):
    _fake_record(monkeypatch, tmp_path, findings=[], passed=2, total=2)
    assert cli.main(["run", "--server", "mcp-server-time", "--version", "1",
                     "--policy", _policy(tmp_path), "--out", str(tmp_path)]) == 0


def test_run_exit_0_low_findings_below_default_threshold(tmp_path, monkeypatch):
    _fake_record(monkeypatch, tmp_path, findings=[_finding("low")])
    assert cli.main(["run", "--server", "mcp-server-time", "--version", "1",
                     "--policy", _policy(tmp_path)]) == 0


@pytest.mark.parametrize("sev,fail_on,want", [
    ("critical", "critical", 1), ("high", "high", 1), ("medium", "medium", 1),
    ("critical", "medium", 1), ("medium", "high", 0), ("low", "low", 1),
    ("critical", "never", 0),
])
def test_run_fail_on_threshold(tmp_path, monkeypatch, sev, fail_on, want):
    _fake_record(monkeypatch, tmp_path, findings=[_finding(sev)])
    assert cli.main(["run", "--server", "mcp-server-time", "--version", "1",
                     "--policy", _policy(tmp_path), "--fail-on", fail_on]) == want


def test_run_exit_1_on_failed_workload_calls(tmp_path, monkeypatch):
    _fake_record(monkeypatch, tmp_path, findings=[], passed=1, total=2)
    assert cli.main(["run", "--server", "mcp-server-time", "--version", "1",
                     "--policy", _policy(tmp_path), "--fail-on", "never"]) == 1


def test_run_json_stdout_is_one_document(tmp_path, monkeypatch, capsys):
    _fake_record(monkeypatch, tmp_path, findings=[_finding("medium")], passed=1, total=2)
    rc = cli.main(["run", "--server", "mcp-server-time", "--version", "1",
                   "--policy", _policy(tmp_path), "--json"])
    captured = capsys.readouterr()
    assert rc == 1
    doc = json.loads(captured.out)          # stdout is exactly one JSON document
    assert captured.err                     # human summary moved to stderr
    assert doc["findings_path"].endswith("findings.json")
    assert doc["workload"] == {"passed": 1, "total": 2}
    assert doc["exit_code"] == 1


# --- observe -------------------------------------------------------------------

def test_observe_exit_1_on_failed_workload(tmp_path, monkeypatch):
    _fake_record(monkeypatch, tmp_path, findings=None, passed=0, total=2)
    assert cli.main(["observe", "--server", "mcp-server-time", "--version", "1"]) == 1


def test_observe_json_no_findings_key_data(tmp_path, monkeypatch, capsys):
    _fake_record(monkeypatch, tmp_path, findings=None)
    assert cli.main(["observe", "--server", "mcp-server-time", "--version", "1", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["findings_path"] is None and doc["findings"] == []
    assert doc["workload"] == {"passed": 2, "total": 2}


# --- usage and environment errors ------------------------------------------------

def test_run_variant_conflicts_with_server(tmp_path, monkeypatch, capsys):
    _fake_record(monkeypatch, tmp_path, findings=None)
    rc = cli.main(["run", "--server", "mcp-server-time", "--version", "1", "--variant", "evil",
                   "--policy", _policy(tmp_path)])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.err.startswith("tripline: error:") and not captured.out


def test_run_missing_policy_is_environment_error(tmp_path, monkeypatch, capsys):
    _fake_record(monkeypatch, tmp_path, findings=None)
    rc = cli.main(["run", "--server", "mcp-server-time", "--version", "1",
                   "--policy", str(tmp_path / "nope.yaml")])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.err.startswith("tripline: error:")


# --- cleanup ---------------------------------------------------------------------

def test_cleanup_prints_removed_names(tmp_path, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "tripline.cleanup",
                        types.SimpleNamespace(remove_stale=lambda: ["ctr-a", "net-b"]))
    assert cli.main(["cleanup"]) == 0
    assert capsys.readouterr().out == "ctr-a\nnet-b\n"


def test_cleanup_quiet_when_nothing_stale(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "tripline.cleanup",
                        types.SimpleNamespace(remove_stale=lambda: []))
    assert cli.main(["cleanup"]) == 0
    assert capsys.readouterr().out == "nothing stale\n"


# --- bench --report ----------------------------------------------------------------

def _result(case_id, findings, flagged):
    return {"case_id": case_id, "condition": "C3", "kind": "variant", "server": "s",
            "from_version": "1", "to_version": "1", "repeat": 0, "classes_detected": ["A1"],
            "classes": ["A1"], "findings": findings, "flagged": flagged}


def test_bench_report_prints_without_writing(tmp_path, capsys):
    results = tmp_path / "results"
    results.mkdir()
    (results / "r.json").write_text(json.dumps(_result("c1", [{"severity": "high", "rule": "network",
                                                               "item": "h"}], True)))
    assert cli.main(["bench", "--report", "--results", str(results)]) == 0
    assert "Detection by attack class" in capsys.readouterr().out
    assert not (results / "results.md").exists()


def test_bench_report_writes_markdown_only_with_md(tmp_path, capsys):
    results = tmp_path / "results"
    results.mkdir()
    (results / "r.json").write_text(json.dumps(_result("c1", [], False)))
    md = tmp_path / "results.md"
    assert cli.main(["bench", "--report", "--results", str(results), "--md", str(md)]) == 0
    assert md.read_text().startswith("# Tripline benchmark report")
    assert not (results / "results.md").exists()


def test_bench_report_no_results_is_environment_error(tmp_path, capsys):
    rc = cli.main(["bench", "--report", "--results", str(tmp_path / "empty")])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.err.startswith("tripline: error:")


# --- policy ---------------------------------------------------------------------

def test_policy_creates_missing_parent_dirs(tmp_path, monkeypatch):
    trace = tmp_path / "t.json"
    t = _trace()
    t.events = [Event("exec", "strace", {"path": "/usr/bin/python3", "argv": [], "ok": True})]
    trace.write_text(json.dumps(t.to_dict()), encoding="utf-8")
    out = tmp_path / "deep" / "nested" / "policy.yaml"
    assert cli.main(["policy", str(trace), "-o", str(out)]) == 0
    assert out.exists()


def test_policy_refuses_a_trace_without_file_or_exec_events(tmp_path, capsys):
    """TRIP-46: a lost strace log must not become an empty (deny everything) policy."""
    trace = tmp_path / "t.json"
    t = _trace()
    t.events = [Event("env_read", "shim-node", {"name": "HOME"})]
    trace.write_text(json.dumps(t.to_dict()), encoding="utf-8")
    out = tmp_path / "policy.yaml"
    assert cli.main(["policy", str(trace), "-o", str(out)]) == 2
    assert "trace has no file or process events; refusing to write a policy" in capsys.readouterr().err
    assert not out.exists()


# --- regressions and bad input ----------------------------------------------------

def test_version_flag(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--version"])
    assert e.value.code == 0 and capsys.readouterr().out.startswith("tripline ")


def test_diff_json(tmp_path, capsys):
    f = tmp_path / "findings.json"
    f.write_text(json.dumps([_finding("medium").__dict__]))
    assert cli.main(["diff", "--findings", str(f), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)[0]["severity"] == "medium"


@pytest.mark.parametrize("name,text,argv", [
    ("t.json", "[1]", ["policy", "{f}", "-o", "{d}/p.yaml"]),
    ("t.json", "garbage", ["policy", "{f}", "-o", "{d}/p.yaml"]),
    ("f.json", '[{"x": 1}]', ["diff", "--findings", "{f}"]),
    ("f.json", "[1]", ["diff", "--findings", "{f}"]),
    ("p.yaml", "a: [1,\n", ["diff", "--policy", "{f}", "{f}"]),
])
def test_bad_input_is_one_line_exit_2(tmp_path, capsys, name, text, argv):
    f = tmp_path / name
    f.write_text(text)
    assert cli.main([a.format(f=f, d=tmp_path) for a in argv]) == 2
    err = capsys.readouterr().err
    assert err.startswith("tripline: error:") and err.count("\n") == 1 and name in err


@pytest.mark.parametrize("argv", [
    ["observe", "--server", "nope", "--version", "1"],
    ["observe", "--variant", "nope"],
    ["observe", "--server", "mcp-server-time", "--version", "1", "--network", "bridge"],
])
def test_bad_target_is_exit_2(tmp_path, capsys, argv):
    assert cli.main([*argv, "--out", str(tmp_path / "o")]) == 2
    err = capsys.readouterr().err
    assert err.startswith("tripline: error:") and err.count("\n") == 1


def test_docker_build_failure_is_exit_2(tmp_path, monkeypatch, capsys):
    def record(*a, **kw):
        raise RuntimeError("docker build failed for x")
    monkeypatch.setattr("tripline.recorder.run.record", record)
    assert cli.main(["observe", "--server", "mcp-server-time", "--version", "1"]) == 2
    assert capsys.readouterr().err.startswith("tripline: error:")


# --- review findings --------------------------------------------------------------

def test_bad_workload_yaml_is_exit_2(tmp_path, monkeypatch, capsys):
    def record(*a, **kw):
        yaml.safe_load("a: [1,\n")
    monkeypatch.setattr("tripline.recorder.run.record", record)
    assert cli.main(["observe", "--server", "mcp-server-time", "--version", "1"]) == 2
    assert capsys.readouterr().err.startswith("tripline: error:")


@pytest.mark.parametrize("patch", [{"severity": "info"}, {"blocked": 2}])
def test_bad_finding_values_are_exit_2(tmp_path, capsys, patch):
    f = tmp_path / "f.json"
    f.write_text(json.dumps([_finding("low").__dict__ | patch]))
    assert cli.main(["diff", "--findings", str(f)]) == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("tripline: error:") and not captured.out


@pytest.mark.parametrize("argv", [
    ["bench", "--md", "x.md"],
    ["bench", "--results", "x"],
    ["bench", "--report", "--quick"],
    ["bench", "--report", "--servers", "nope"],
    ["bench", "--report", "--repeats", "9"],
    ["diff", "--findings", "a.json", "--policy", "p.yaml"],
    ["diff", "--findings", "a.json", "t.json"],
])
def test_ignored_flag_combinations_are_exit_2(capsys, monkeypatch, argv):
    monkeypatch.setattr("tripline.bench.run_bench", lambda *a, **kw: pytest.fail("bench ran"))
    assert cli.main(argv) == 2
    assert capsys.readouterr().err.startswith("tripline: error:")


@pytest.mark.parametrize("text", [
    "{}",                      # not a list: a CI gate must not pass on a broken file
    '{"a": 1}',
    '["x"]',
    '[{"rank": 1, "severity": "low", "rule": "r", "item": "i", "evidence": ["e"], "blocked": 0, "note": "n"}]',
    '[{"rank": 1, "severity": "low", "rule": "r", "item": "i", "evidence": "e", "blocked": null, "note": "n"}]',
    '[{"rank": "1", "severity": "low", "rule": "r", "item": "i", "evidence": [], "blocked": null, "note": "n"}]',
])
def test_findings_file_must_be_a_list_of_well_formed_findings(tmp_path, capsys, text):
    f = tmp_path / "f.json"
    f.write_text(text, encoding="utf-8")
    assert cli.main(["diff", "--findings", str(f)]) == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("tripline: error:") and not captured.out


def test_run_bad_findings_file_is_exit_2(tmp_path, monkeypatch, capsys):
    _fake_record(monkeypatch, tmp_path, findings=[_finding("info")])
    assert cli.main(["run", "--server", "mcp-server-time", "--version", "1",
                     "--policy", _policy(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("tripline: error:") and not captured.out


def test_subprocess_error_is_exit_2(monkeypatch, capsys):
    import subprocess

    def boom(args):
        raise subprocess.TimeoutExpired(["docker", "build"], 600)

    monkeypatch.setattr(cli, "_cmd_cleanup", boom)
    assert cli.main(["cleanup"]) == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("tripline: error:") and captured.err.count("\n") == 1


def test_bad_workload_entry_is_exit_2(tmp_path, capsys):
    w = tmp_path / "w.yaml"
    w.write_text("name: w\ncalls:\n- 123\n", encoding="utf-8")
    assert cli.main(["observe", "--server", "mcp-server-time", "--version", "2026.12.5",
                     "--workload", str(w), "--out", str(tmp_path / "o")]) == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("tripline: error:") and captured.err.count("\n") == 1


def test_debug_env_zero_is_off(monkeypatch, capsys):
    monkeypatch.setenv("TRIPLINE_DEBUG", "0")
    assert cli.main(["diff"]) == 2
    assert capsys.readouterr().err.startswith("tripline: error:")
