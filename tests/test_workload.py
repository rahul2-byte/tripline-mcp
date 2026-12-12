import sys
import textwrap

import pytest

from tripline.workload import check_call, load_workload, run_workload

FAKE_SERVER = textwrap.dedent('''
    from mcp.server.fastmcp import FastMCP
    m = FastMCP("fake")
    @m.tool()
    def echo(text: str) -> str:
        return "echo:" + text
    @m.tool()
    def boom() -> str:
        raise RuntimeError("nope")
    m.run()
''')


def test_check_call():
    assert check_call({}, False, "x") == (True, None)
    assert check_call({"expect_contains": "ab"}, False, "xaby")[0]
    assert not check_call({"expect_contains": "zz"}, False, "xaby")[0]
    assert not check_call({}, True, "err")[0]


def test_load_workload_shipped():
    for n in ("mcp-server-time", "mcp-server-fetch"):
        w = load_workload(f"workloads/{n}.yaml")
        assert w["name"] == n and w["calls"]


def test_load_workload_invalid(tmp_path):
    p = tmp_path / "w.yaml"
    p.write_text("name: x\ncalls: [{args: {}}]\n")
    with pytest.raises(ValueError):
        load_workload(p)


@pytest.mark.parametrize("text", [
    "- 1\n",                                   # top level not a mapping
    "name: w\ncalls: {}\n",                    # calls not a list
    "name: w\ncalls:\n- 123\n",                # call entry not a mapping
    "name: w\ncalls:\n- tool: t\n  args: [1]\n",  # args not a mapping
])
def test_load_workload_bad_shapes_are_value_errors(tmp_path, text):
    p = tmp_path / "w.yaml"
    p.write_text(text)
    with pytest.raises(ValueError):
        load_workload(p)


def test_run_workload_against_local_fake_server(tmp_path):
    script = tmp_path / "fake.py"
    script.write_text(FAKE_SERVER)
    wl = {"name": "fake", "calls": [
        {"tool": "echo", "args": {"text": "hi"}, "expect_contains": "echo:hi"},
        {"tool": "echo", "args": {"text": "hi"}, "expect_contains": "WRONG"},
        {"tool": "boom"},
        {"tool": "missing_tool"},
    ]}
    res = run_workload([sys.executable, str(script)], wl, call_timeout=20)
    assert [c["ok"] for c in res.calls] == [True, False, False, False]
    assert res.passed == 1 and res.total == 4


def test_run_workload_server_never_starts():
    wl = {"name": "dead", "calls": [{"tool": "x"}]}
    res = run_workload([sys.executable, "-c", "pass"], wl, call_timeout=5)
    assert res.total == 1 and res.passed == 0
