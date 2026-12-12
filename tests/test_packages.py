"""TRIP-22: observe/run for any npm or PyPI package: spec resolution, CLI arguments, startup failure.

No Docker: record() is driven with the same fakes as tests/test_out_dir.py.
"""
import sys
from pathlib import Path

import pytest

from tripline import catalog, cli
from tripline.recorder import docker as docker_mod
from tripline.recorder import run as run_mod
from tripline.schema import ServerSpec, Trace, WorkloadResult
from tripline.workload import run_workload

from test_interrupt_cleanup import FakeSidecar


# --- spec resolution -------------------------------------------------------------

def test_npm_entry():
    e = catalog.package_entry("node", "@scope/pkg", "1.2.3", args=("--root", "/workspace"))
    assert e.runtime == "node" and e.package == "@scope/pkg" and e.command == ()
    assert e.args == ("--root", "/workspace")
    assert e.name.startswith("npm-scope-pkg-") and e.name not in catalog.CATALOG
    # one docker image name per package: a scoped name must not collide with an unscoped one
    assert e.name != catalog.package_entry("node", "scope-pkg", "1.2.3").name
    assert e.name == catalog.package_entry("node", "@scope/pkg", "9.9.9").name  # stable across versions


def test_pypi_entry_normalizes_the_name():
    a = catalog.package_entry("python", "Some_MCP.Server", "0.4.0")
    b = catalog.package_entry("python", "some-mcp-server", "0.4.0")
    assert a.name == b.name and a.name.startswith("pypi-some-mcp-server-")


@pytest.mark.parametrize("runtime,package,version", [
    ("node", "--registry=http://x", "1.0.0"),
    ("node", "git+https://example.invalid/x.git", "1.0.0"),
    ("node", "../x", "1.0.0"),
    ("python", "-r", "1.0.0"),
    ("python", "pkg @ http://x", "1.0.0"),
    ("node", "pkg", "latest"),
    ("node", "pkg", "^1.0.0"),
    ("python", "pkg", ">=1"),
])
def test_only_registry_names_and_pinned_versions(runtime, package, version):
    with pytest.raises(ValueError):
        catalog.package_entry(runtime, package, version)


def test_image_tag_is_valid_for_build_metadata():
    assert catalog.image_tag("npm-x", "1.0.0+build.1") == "tripline/srv-npm-x:1.0.0_build.1"
    assert catalog.image_tag("mcp-server-time", "2026.12.5") == "tripline/srv-mcp-server-time:2026.12.5"


@pytest.mark.parametrize("runtime,package,bins,want", [
    ("node", "@scope/pkg", ["whatever"], "whatever"),                # only one bin: use it
    ("node", "@scope/pkg", ["helper", "pkg"], "pkg"),                # several: the package name
    ("python", "Some_MCP.Server", ["x", "some-mcp-server"], "some-mcp-server"),
])
def test_bin_is_found(runtime, package, bins, want):
    e = catalog.package_entry(runtime, package, "1.0.0", args=("a",))
    assert catalog.resolve_command(e, bins).command == (f"/opt/srv/bin/{want}", "a")


def test_bin_ambiguity_lists_the_bins_and_accepts_bin():
    e = catalog.package_entry("node", "pkg", "1.0.0")
    with pytest.raises(ValueError, match=r"--bin.*alpha, beta"):
        catalog.resolve_command(e, ["beta", "alpha"])
    e = catalog.package_entry("node", "pkg", "1.0.0", bin="beta")
    assert catalog.resolve_command(e, ["beta", "alpha"]).command == ("/opt/srv/bin/beta",)


def test_unknown_bin_and_no_bin_are_errors():
    with pytest.raises(ValueError, match="alpha"):
        catalog.resolve_command(catalog.package_entry("node", "pkg", "1.0.0", bin="nope"), ["alpha"])
    with pytest.raises(ValueError, match="no executable"):
        catalog.resolve_command(catalog.package_entry("node", "pkg", "1.0.0"), [])


def test_server_spec_from_package_entry():
    e = catalog.resolve_command(catalog.package_entry("node", "pkg", "1.0.0"), ["pkg"])
    s = catalog.server_spec(e.name, "1.0.0", e)
    assert (s.name, s.runtime, s.command) == (e.name, "node", ["/opt/srv/bin/pkg"])


# --- CLI arguments ---------------------------------------------------------------

def _capture(monkeypatch, tmp_path, meta=None, total=0):
    seen = {}

    def record(name, version, **kw):
        seen.update(kw, name=name, version=version)
        calls = [{"tool": "t", "args": {}, "ok": True}] * total
        t = Trace(server=ServerSpec(name="n", version="1", image="i", command=["c"]), mode="observe",
                  seed=0, workload=WorkloadResult(name="default", calls=calls),
                  meta={"timings": {"wall_s": 0.1}, **(meta or {})})
        return t, tmp_path

    monkeypatch.setattr("tripline.recorder.run.record", record)
    return seen


def test_cli_npm_with_server_args(monkeypatch, tmp_path):
    seen = _capture(monkeypatch, tmp_path)
    assert cli.main(["observe", "--npm", "@scope/pkg", "--version", "1.2.3", "--out", str(tmp_path),
                     "--", "--root", "/workspace", "--", "x"]) == 0
    e = seen["package"]
    assert (e.package, e.runtime, seen["version"]) == ("@scope/pkg", "node", "1.2.3")
    assert e.args == ("--root", "/workspace", "--", "x")


def test_cli_pypi_run_with_bin(monkeypatch, tmp_path):
    seen = _capture(monkeypatch, tmp_path)
    p = tmp_path / "p.yaml"
    p.write_text("policy_version: 1\nserver:\n  name: x\n  version: '1'\n")
    assert cli.main(["run", "--pypi", "some-mcp-server", "--version", "0.4.0", "--bin", "srv",
                     "--policy", str(p)]) == 0
    e = seen["package"]
    assert (e.package, e.runtime, e.bin, e.args) == ("some-mcp-server", "python", "srv", ())


def test_cli_catalog_path_is_unchanged(monkeypatch, tmp_path):
    seen = _capture(monkeypatch, tmp_path)
    assert cli.main(["observe", "--server", "mcp-server-time", "--version", "1"]) == 0
    assert (seen["name"], seen["version"], seen["package"]) == ("mcp-server-time", "1", None)


@pytest.mark.parametrize("argv", [
    ["--npm", "a", "--pypi", "b", "--version", "1"],
    ["--npm", "a", "--server", "mcp-server-time", "--version", "1"],
    ["--npm", "a", "--variant", "evil-a3-readssh"],
    ["--npm", "a"],
    ["--npm", "a", "--version", "latest"],
    ["--server", "mcp-server-time", "--version", "1", "--bin", "x"],
    ["--server", "mcp-server-time", "--version", "1", "--", "--extra"],
    ["--variant", "evil-a3-readssh", "--", "x"],
])
def test_cli_bad_target_is_one_line_exit_2(monkeypatch, capsys, argv):
    monkeypatch.setattr("tripline.recorder.run.record", lambda *a, **kw: pytest.fail("record ran"))
    assert cli.main(["observe", *argv]) == 2
    err = capsys.readouterr().err
    assert err.startswith("tripline: error:") and err.count("\n") == 1


def test_cli_startup_failure_with_findings_is_exit_1(monkeypatch, tmp_path, capsys):
    _capture(monkeypatch, tmp_path, meta={"startup_error": "server failed to start: boom"})
    p = tmp_path / "p.yaml"
    p.write_text("policy_version: 1\nserver:\n  name: x\n  version: '1'\n")
    assert cli.main(["run", "--npm", "a", "--version", "1", "--policy", str(p)]) == 1
    assert "failed to start" in capsys.readouterr().err


# --- startup detection (real MCP client, no Docker) --------------------------------

def test_run_workload_reports_a_server_that_exits_at_startup(tmp_path):
    r = run_workload([sys.executable, "-c", "raise SystemExit(1)"], {"name": "default", "calls": []},
                     stderr_path=tmp_path / "err")
    assert r.startup_error and r.total == 0
    assert getattr(r, "tools", []) == []


# --- record() with a package -------------------------------------------------------

@pytest.fixture
def fake_docker(monkeypatch):
    state = {"cmd": None, "startup_error": None, "stderr": b"", "bins": ["pkg"]}
    monkeypatch.setattr(run_mod, "ensure_image", lambda name, version, log=None, entry=None: "sha256:fake")
    monkeypatch.setattr(run_mod, "list_bins", lambda image, entry: state["bins"])
    monkeypatch.setattr(run_mod, "tool_versions", lambda image: {})
    monkeypatch.setattr(run_mod, "Sidecar", FakeSidecar)
    monkeypatch.setattr(run_mod.subprocess, "run",
                        lambda cmd, **kw: run_mod.subprocess.CompletedProcess(cmd, 0, "", ""))

    def workload(cmd, wl, env=None, call_timeout=20.0, stderr_path=None):
        state.update(cmd=cmd, workload=wl)
        Path(stderr_path).write_text("")
        for i, a in enumerate(cmd):
            if a == "-v" and cmd[i + 1].endswith(":/trace"):
                Path(cmd[i + 1].rsplit(":", 1)[0], "server.stderr").write_bytes(state["stderr"])
        r = WorkloadResult(name=wl["name"], calls=[])
        r.startup_error = state["startup_error"]
        return r

    monkeypatch.setattr(run_mod, "run_workload", workload)
    return state


def _entry(**kw):
    return catalog.package_entry("node", "pkg", "1.0.0", **kw)


def test_record_package_uses_default_workload_and_resolved_bin(fake_docker, tmp_path):
    e = _entry(args=("--flag",))
    trace, out = run_mod.record(e.name, "1.0.0", package=e, out_dir=tmp_path / "o")
    assert fake_docker["workload"] == {"name": "default", "calls": []}
    assert fake_docker["cmd"][-2:] == ["/opt/srv/bin/pkg", "--flag"]
    assert trace.server.command == ["/opt/srv/bin/pkg", "--flag"]
    assert "startup_error" not in trace.meta


def test_record_startup_failure_raises_with_stderr_tail(fake_docker, tmp_path):
    fake_docker["startup_error"] = "McpError: Connection closed"
    fake_docker["stderr"] = b"noise\n\x1b[31mError: API_KEY is required\x1b[0m\n"
    e = _entry()
    with pytest.raises(run_mod.ServerStartError) as ei:
        run_mod.record(e.name, "1.0.0", package=e, out_dir=tmp_path / "o")
    msg = str(ei.value)
    assert "failed to start" in msg and "API_KEY is required" in msg and "\x1b" not in msg
    assert not (tmp_path / "o").exists()


def test_record_startup_failure_under_a_policy_keeps_the_findings(fake_docker, tmp_path, monkeypatch):
    """Blocked behavior may be why the new version does not start: report it, do not error out."""
    def findings(policy, trace, stage, **kw):
        trace.meta["findings"] = 1

    monkeypatch.setattr(run_mod, "_write_findings", findings)
    fake_docker["startup_error"] = "McpError: Connection closed"
    e = _entry()
    trace, out = run_mod.record(e.name, "1.0.0", package=e, mode="nodefense", policy=object(),
                                out_dir=tmp_path / "o")
    assert "failed to start" in trace.meta["startup_error"] and (out / "trace.json").exists()


def test_stderr_tail_never_follows_a_symlink(tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("host secret\n")
    (tmp_path / "server.stderr").symlink_to(secret)
    assert run_mod._stderr_tail(tmp_path / "server.stderr", tmp_path / "missing") == ""


def _fake_build(monkeypatch, results):
    calls = []

    def run(cmd, **kw):
        calls.append(list(cmd))
        rc, out = results[len(calls) - 1]
        if hasattr(kw.get("stdout"), "write"):   # captured builds go through a temporary file
            kw["stdout"].write(out.encode())
            out = None
        return docker_mod.subprocess.CompletedProcess(cmd, rc, out, None)

    monkeypatch.setattr(docker_mod.subprocess, "run", run)
    monkeypatch.setattr(docker_mod, "image_id", lambda tag: "sha256:x" if calls and not results[len(calls) - 1][0] else None)
    return calls


def test_pypi_build_retries_on_python_313(monkeypatch):
    calls = _fake_build(monkeypatch, [(1, "ERROR: No matching distribution found for x==1\n"), (0, "")])
    e = catalog.package_entry("python", "x", "1")
    assert docker_mod.ensure_image(e.name, "1", entry=e) == "sha256:x"
    assert "PYTHON=3.13" not in calls[0] and "PYTHON=3.13" in calls[1]
    assert calls[1][-1] == calls[0][-1]  # the build context stays last


def test_build_failure_shows_the_registry_error(monkeypatch):
    calls = _fake_build(monkeypatch, [(1, "noise\n\x1b[91mnpm error 404 no such package\x1b[0m\n")])
    with pytest.raises(RuntimeError, match=r"npm error 404 no such package") as ei:
        docker_mod.ensure_image(_entry().name, "1.0.0", entry=_entry())
    assert "\x1b" not in str(ei.value) and len(calls) == 1


def test_list_bins_runs_a_locked_down_probe(monkeypatch):
    seen = {}

    def run(cmd, **kw):
        seen["cmd"] = cmd
        return docker_mod.subprocess.CompletedProcess(cmd, 0, '["a", "../../etc/x", "-b"]\n', "")

    monkeypatch.setattr(docker_mod.subprocess, "run", run)
    assert docker_mod.list_bins("img", _entry()) == ["a"]  # unsafe names are dropped
    cmd = seen["cmd"]
    for flag, value in (("--network", "none"), ("--cap-drop", "ALL"), ("--user", "65534:65534")):
        assert cmd[cmd.index(flag) + 1] == value
    assert cmd[-1] == "pkg"  # the package name is an argument, never part of the script


def test_untrusted_packages_build_without_install_scripts(monkeypatch):
    calls = _fake_build(monkeypatch, [(0, "")])
    docker_mod.ensure_image(_entry().name, "1.0.0", entry=_entry())
    assert "UNTRUSTED=1" in calls[0]
    calls = _fake_build(monkeypatch, [(0, "")])
    docker_mod.ensure_image("mcp-server-time", "2026.12.5")   # catalog server: pinned, known
    assert "UNTRUSTED=0" in calls[0]
    for name in ("Dockerfile.node", "Dockerfile.python"):
        text = (docker_mod.DOCKERFILES / name).read_text()
        assert ("--ignore-scripts" if name.endswith("node") else "--only-binary :all:") in text


def test_captured_build_output_is_capped(monkeypatch):
    _fake_build(monkeypatch, [(1, "x" * (docker_mod._BUILD_TAIL * 3) + "\nnpm error 404 gone\n")])
    with pytest.raises(RuntimeError, match="npm error 404 gone"):
        docker_mod.ensure_image(_entry().name, "1.0.0", entry=_entry())


# --- TRIP-46: a server that ignores a closed stdin --------------------------------

def _still_running(monkeypatch, fake_docker, log):
    """The MCP client gives up before the server exits, so nothing arrives on stderr; `log` is what
    `docker cp` finds in the stopped container (None: nothing)."""
    calls = []
    inner = run_mod.run_workload

    def workload(*a, **kw):
        r = inner(*a, **kw)
        r.tools = []  # tools/list answered
        return r

    def docker(*args, timeout=60):
        calls.append(args[0])
        if args[0] == "cp":
            if log is None:
                return run_mod.subprocess.CompletedProcess(args, 1, "", "no such file")
            Path(args[2]).write_text(log)
        return run_mod.subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(run_mod, "run_workload", workload)
    monkeypatch.setattr(run_mod, "_docker", docker)
    return calls


def test_record_reads_the_strace_log_of_a_server_that_did_not_exit(fake_docker, tmp_path, monkeypatch):
    calls = _still_running(monkeypatch, fake_docker,
                           '7 execve("/opt/srv/bin/pkg", ["pkg"], 0x7ffd /* 3 vars */) = 0\n')
    e = _entry()
    trace, _ = run_mod.record(e.name, "1.0.0", package=e, out_dir=tmp_path / "o")
    assert [x.attrs["path"] for x in trace.events if x.kind == "exec"] == ["/opt/srv/bin/pkg"]
    assert calls.index("stop") < calls.index("cp")
    assert "--rm" not in fake_docker["cmd"]  # the stopped container must still hold the log


def test_record_fails_loudly_when_a_server_that_ran_left_no_syscall_log(fake_docker, tmp_path, monkeypatch):
    _still_running(monkeypatch, fake_docker, None)
    e = _entry()
    with pytest.raises(run_mod.NoEventsError, match="no file or process events"):
        run_mod.record(e.name, "1.0.0", package=e, out_dir=tmp_path / "o")
    assert not (tmp_path / "o").exists()
