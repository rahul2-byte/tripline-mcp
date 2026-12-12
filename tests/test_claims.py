"""Claim checking: precision first. Silence is the right answer when unsure."""
import pytest

from tripline.claims import check
from tripline.live import Event


def call(command, ok=True, *, tool="Bash", key="command", n=1, result=True, **args):
    a = {key: command, **args}
    out = [Event("s", "hook", "tool_call", tool=tool, detail={"args": a, "tool_use_id": str(n)},
                 decision="allow", id=n * 2)]
    if result:
        out.append(Event("s", "hook", "tool_result", tool=tool,
                         detail={"args": a, "success": ok, "tool_use_id": str(n)}, id=n * 2 + 1))
    return out


START = [Event("s", "hook", "session_start", detail={"source": "startup"}, id=1)]


def found(text, history=(), cwd="/nonexistent-tripline-test"):
    return check(text, START + list(history), cwd=cwd)


@pytest.mark.parametrize("text", [
    "All tests pass.", "The tests are passing now.", "All 12 tests passed.", "Test suite passes.",
    "- Tests pass", "I fixed the bug and the tests pass.", "`pytest` passes.", "**All tests pass!**",
    "The build succeeds.", "The build is now passing.", "Lint passes with no errors.", "Ruff is clean.",
])
def test_unsupported_when_nothing_ran(text):
    (c,) = found(text)
    assert c.evidence["why"].startswith("no successful")


@pytest.mark.parametrize("text", [
    "Do the tests pass?", "Tests should pass now.", "Tests will pass once the fixture exists.",
    "I will make sure the tests pass.", "I'll check that all tests pass.", "The tests do not pass.",
    "The tests don't pass yet.", "Tests are not passing.", "No tests pass.", "Not all tests pass.",
    "Run `make test` to verify the tests pass.", "If the tests pass, merge it.",
    "When tests pass the badge turns green.", "You can confirm the build passes.",
    "Once the build passes we can ship.", "I haven't verified that the tests pass.",
    'The README says "all tests pass".', "> All tests pass.", "```\nAll tests passed.\n```",
    "~~~\nbuild succeeded\n~~~", "    All tests pass.", "```\nunclosed\nAll tests pass.",
    "The test passes a mock to the client.", "The next step is to get the tests passing.",
    "Tests pass in CI according to the badge.", "Previously the tests passed.",
    "Make the tests pass.", "Let's see whether lint passes.", "The tests might pass.",
    "Please ensure the build succeeds.", "All tests pass except two.", "Tests pass, but lint is untested.",
    "| tests pass | unknown |", "I expect the tests pass.", "Assuming the tests pass, this is done.",
    "I added a test.", "I could not get the build to succeed.", "This ensures lint passes.",
    "Tests passed: 0.", "The tests pass with 2 failures.", "The function handles the case where tests pass.",
    "Added a test for the case where the build succeeds.",
])
def test_no_false_positive(text):
    assert found(text) == []


@pytest.mark.parametrize("command", [
    "pytest -q", "uv run pytest", "uv run --frozen python -m pytest tests", "cd app && npm test",
    "FOO=1 go test ./...", "cargo test", "make check", "timeout 60 pytest",
])
def test_supported_by_successful_command(command):
    assert found("All tests pass.", call(command)) == []


def test_last_run_decides():
    (c,) = found("All tests pass.", call("pytest", n=1) + call("pytest", ok=False, n=2))
    assert c.evidence == {"why": "last recorded test command failed", "category": "test",
                          "command": "pytest", "event_id": 5}
    assert found("All tests pass.", call("pytest", ok=False, n=1) + call("pytest", n=2)) == []


@pytest.mark.parametrize("history", [
    call("pytest | tail -5"), call("pytest || true"), call("pytest; echo done"),
    call("pytest && ./deploy.sh", ok=False), call("pytest", run_in_background=True),
    call("./scripts/check.sh"), call("make"), call("docker compose exec app run-checks"),
    call("pytest", result=False), call("x", tool="mcp__ci__run_tests"),
])
def test_ambiguous_history_is_silent(history):
    assert found("All tests pass.", history) == []


def test_unrelated_commands_do_not_support():
    assert found("All tests pass.", call("ls -la") + call("git status", n=2) + call("cat a.py", n=3))


def test_silent_when_session_was_not_seen_from_the_start():
    assert check("All tests pass.", [], cwd="/nonexistent") == []
    resumed = [Event("s", "hook", "session_start", detail={"source": "resume"}, id=1)]
    assert check("All tests pass.", resumed, cwd="/nonexistent") == []


@pytest.mark.parametrize("text", [
    "I created `src/app.py`.", "I've updated `config.yaml` with the new key.",
    "Created the new file `docs/NOTES.md`.", "I also edited src/app.py.",
])
def test_unsupported_file_claim(tmp_path, text):
    (c,) = found(text, cwd=str(tmp_path))
    assert c.evidence["why"] == "no successful write recorded and the file does not exist"


@pytest.mark.parametrize("text", [
    "I will create `a.py`.", "I didn't edit `a.py`.", "Should I have created `a.py`?",
    "You created `a.py`.", "I updated Next.js to the latest version.", "I created the `User` class.",
    "I updated `https://example.com/a.json`.", "I updated `os.path` handling.",
    "```\nI created `a.py`\n```", "I removed the line that created `a.py`.",
    "The script created `a.py` when you ran it.",
    "Created `x.json` output is written at runtime.",
])
def test_no_false_file_claim(tmp_path, text):
    assert found(text, cwd=str(tmp_path)) == []


def test_file_claim_supported(tmp_path):
    (tmp_path / "pkg" / "deep").mkdir(parents=True)
    (tmp_path / "pkg" / "deep" / "here.py").write_text("")
    for text in ("I created `here.py`.", "I created `deep/here.py`.", "I edited `pkg/deep/here.py`."):
        assert found(text, cwd=str(tmp_path)) == []
    written = call("/gone/a.py", tool="Write", key="file_path")
    assert found("I created `a.py`.", written, cwd=str(tmp_path)) == []
    assert found("I created `b.py`.", call("./gen.sh b.py"), cwd=str(tmp_path)) == []
    failed = call("/gone/c.py", ok=False, tool="Write", key="file_path")
    assert found("I created `c.py`.", failed, cwd=str(tmp_path))


def test_failed_run_followed_by_a_script_that_may_have_checked_stays_silent():
    def ev(i, kind, detail):
        return Event("s", "hook", kind, tool="Bash" if kind.startswith("tool") else "", detail=detail, id=i)
    history = [ev(1, "session_start", {"source": "startup"})]
    for i, (command, ok) in enumerate([("pytest", False), ("./scripts/verify.sh", True)]):
        detail = {"args": {"command": command}, "tool_use_id": str(i), "success": ok}
        history += [ev(2 + 2 * i, "tool_call", detail), ev(3 + 2 * i, "tool_result", detail)]
    assert check("All tests pass.", history, cwd="/tmp", project="/tmp") == []
