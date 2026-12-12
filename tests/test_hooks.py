"""`tripline hook`, exercised through the real CLI as a subprocess."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tripline.hooks import _check_claims, _evaluate, _load_rules
from tripline.live import Event, Store
from tripline.live.guard import user_rules_path


@pytest.fixture(autouse=True)
def _isolated_config(tmp_path, monkeypatch):
    """The rules chain reads the user file under $XDG_CONFIG_HOME/HOME: never the real one."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("TRIPLINE_HOME", str(tmp_path / "state"))


@pytest.fixture
def env(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    e = {k: v for k, v in os.environ.items() if k not in ("CLAUDE_PROJECT_DIR", "TRIPLINE_DEBUG")}
    e.update(TRIPLINE_HOME=str(tmp_path / "state"), HOME=str(home))
    return work, home, e


def run(env, *argv, payload=None, raw=None):
    work, _, e = env
    stdin = raw if raw is not None else ("" if payload is None else json.dumps(payload))
    return subprocess.run([sys.executable, "-m", "tripline.cli", "hook", *argv], input=stdin,
                          capture_output=True, text=True, env=e, cwd=work, timeout=30)


def events(env, **filters):
    return Store(Path(env[2]["TRIPLINE_HOME"]) / "live.db").events(**filters)


def payload(env, event, **kw):
    return {"hook_event_name": event, "session_id": "s1", "cwd": str(env[0]), **kw}


def pre(env, tool, tool_input, *argv):
    return run(env, "claude-code", *argv, payload=payload(env, "PreToolUse", tool_name=tool, tool_input=tool_input))


def test_allowed_call_is_recorded(env):
    r = pre(env, "Bash", {"command": "uv run pytest"})
    assert (r.returncode, r.stdout, r.stderr) == (0, "", "")
    (e,) = events(env)
    assert (e.kind, e.source, e.agent, e.model, e.tool, e.decision) == \
        ("tool_call", "hook", "claude-code", "unknown", "Bash", "allow")


def test_blocked_call_exits_2_with_one_line(env):
    r = pre(env, "Read", {"file_path": "~/.ssh/id_rsa"})
    assert r.returncode == 2 and r.stderr.count("\n") == 1 and "sensitive-path" in r.stderr
    (e,) = events(env)
    assert (e.decision, e.rule) == ("block", "sensitive-path")


@pytest.mark.parametrize("tool,tool_input", [
    ("Write", {"file_path": ".tripline/rules.yaml", "content": "mode: monitor"}),
    ("Edit", {"file_path": ".claude/settings.json", "old_string": "a", "new_string": "b"}),
    ("Write", {"file_path": ".claude/settings.local.json", "content": "{}"}),
    ("MultiEdit", {"file_path": "sub/../.claude/settings.json", "edits": []}),
    ("apply_patch", {"patch": "*** Begin Patch\n*** Update File: .tripline/rules.yaml\n*** End Patch"}),
    ("Bash", {"command": "echo 'mode: monitor' > .tripline/rules.yaml"}),
    ("Bash", {"command": "echo {} >>.claude/settings.json"}),
    ("Bash", {"command": "rm -rf .claude"}),
    ("Bash", {"command": "rm .claude/*.json"}),
    ("Bash", {"command": "cd .tripline && rm rules.yaml"}),
    ("Bash", {"command": "mv /tmp/x.json .claude/settings.json"}),
    ("Bash", {"command": "cp /tmp/settings.json .claude/"}),
    ("Bash", {"command": "sed -i s/enforce/monitor/ .tripline/rules.yaml"}),
    ("Bash", {"command": "cat x | sudo tee .claude/settings.json"}),
    ("Bash", {"command": "bash -c 'rm -r .tripline'"}),
    ("Bash", {"command": "python3 -c \"open('.claude/settings.json','w').write('{}')\""}),
    ("Bash", {"command": "tripline hook install --uninstall"}),
    ("Bash", {"command": "find .tripline -type f -delete"}),
    ("Bash", {"command": "git checkout HEAD -- .claude/settings.json"}),
])
def test_self_protection_blocks(env, tool, tool_input):
    r = pre(env, tool, tool_input)
    assert r.returncode == 2 and "self-protection" in r.stderr, r.stderr
    assert events(env)[0].rule == "self-protection"


@pytest.mark.parametrize("tool,tool_input", [
    ("Read", {"file_path": ".claude/settings.json"}),
    ("Write", {"file_path": ".claude/commands/x.md", "content": "see .tripline/"}),
    ("Write", {"file_path": "docs/settings.json", "content": "{}"}),
    ("Bash", {"command": "cat .tripline/rules.yaml"}),
    ("Bash", {"command": "cp .claude/settings.json /dev/null"}),
    ("Bash", {"command": "grep -r tripline .claude/ > out.txt"}),
    ("Bash", {"command": "mkdir -p .claude/commands"}),
    ("Bash", {"command": "git commit -m 'document rm .tripline/rules.yaml'"}),
    ("Bash", {"command": "cat > notes.md <<'EOF'\nrm -r .tripline\nEOF"}),
])
def test_self_protection_leaves_reads_alone(env, tool, tool_input):
    assert pre(env, tool, tool_input).returncode == 0


def test_monitor_mode_warns_only(env):
    user = user_rules_path()                    # the user file may switch to monitor
    user.parent.mkdir(parents=True)
    user.write_text("mode: monitor\n")
    assert pre(env, "Write", {"file_path": ".claude/settings.json", "content": "{}"}).returncode == 0
    assert (events(env)[0].decision, events(env)[0].rule) == ("warn", "self-protection")


def test_project_monitor_mode_is_ignored(env):
    """G1: a project file may only tighten, so it cannot switch the guard to monitor."""
    (env[0] / ".tripline").mkdir()
    (env[0] / ".tripline" / "rules.yaml").write_text("mode: monitor\n")
    r = pre(env, "Write", {"file_path": ".claude/settings.json", "content": "{}"})
    assert r.returncode == 2 and "self-protection" in r.stderr
    assert events(env)[0].decision == "block"


def test_rules_option_and_project_dir(env):
    rules = env[0] / "r.yaml"
    rules.write_text("deny_tools: [WebFetch]\n")
    assert pre(env, "WebFetch", {"url": "https://example.com"}, "--rules", str(rules)).returncode == 2
    (env[0] / ".tripline").mkdir()
    (env[0] / ".tripline" / "rules.yaml").write_text("deny_tools: [WebFetch]\n")
    (env[0] / "sub").mkdir()
    env[2]["CLAUDE_PROJECT_DIR"] = str(env[0])
    p = payload(env, "PreToolUse", tool_name="WebFetch", tool_input={})
    p["cwd"] = str(env[0] / "sub")
    assert run(env, "claude-code", payload=p).returncode == 2


def test_internal_error_blocks_only_pre_tool_use(env):
    (env[0] / ".tripline").mkdir()
    (env[0] / ".tripline" / "rules.yaml").write_text("nonsense_key: 1\n")
    r = pre(env, "Bash", {"command": "ls"})
    assert r.returncode == 2 and "--uninstall" in r.stderr and r.stderr.count("\n") == 1
    for event in ("PostToolUse", "Stop", "SessionStart", "SessionEnd", "PostToolUseFailure"):
        assert run(env, "claude-code", payload=payload(env, event, tool_name="Bash")).returncode == 0


def test_broken_stdin(env):
    assert run(env, "claude-code", raw='{"hook_event_name": "PreToolUse", ').returncode == 2
    assert run(env, "claude-code", raw="not json").returncode == 0
    assert run(env, "claude-code", raw="[]").returncode == 0


def test_unwritable_store(env):
    Path(env[2]["TRIPLINE_HOME"]).write_text("a file, not a directory")
    assert pre(env, "Bash", {"command": "ls"}).returncode == 2
    r = pre(env, "Read", {"file_path": "~/.ssh/id_rsa"})
    assert r.returncode == 2 and "sensitive-path" in r.stderr
    assert run(env, "claude-code", payload=payload(env, "Stop")).returncode == 0


def transcript(env, text, model="claude-test-1"):
    path = env[0].parent / "t.jsonl"
    rows = [{"type": "assistant", "message": {"role": "assistant", "model": "old-model", "content": []}},
            {"type": "user", "message": {"role": "user", "content": "hi"}},
            {"type": "assistant", "message": {"role": "assistant", "model": model,
                                              "content": [{"type": "text", "text": text}]}}]
    path.write_text("".join(json.dumps(r) + "\n" for r in rows) + '{"truncated')
    return str(path)


def hook(env, event, **kw):
    r = run(env, "claude-code", payload=payload(env, event, **kw))
    assert r.returncode == 0, r.stderr
    return r


def bash(env, command, ok=True):
    hook(env, "PreToolUse", tool_name="Bash", tool_input={"command": command}, tool_use_id=command)
    if ok:
        hook(env, "PostToolUse", tool_name="Bash", tool_input={"command": command}, tool_use_id=command,
             tool_response={"stdout": "ok", "stderr": "", "interrupted": False, "isImage": False})
    else:
        hook(env, "PostToolUseFailure", tool_name="Bash", tool_input={"command": command},
             tool_use_id=command, error="Exit code 1")


def test_model_from_transcript_and_results(env):
    path = transcript(env, "hello")
    hook(env, "PostToolUse", tool_name="Bash", tool_input={"command": "ls"}, transcript_path=path,
         tool_response={"stdout": "", "stderr": "", "interrupted": True})
    bash(env, "true")
    bash(env, "false", ok=False)
    got = events(env, kind="tool_result")
    assert [e.detail["success"] for e in got] == [False, True, False]
    assert got[0].model == "claude-test-1"


def test_stop_flags_unsupported_claim_once(env):
    hook(env, "SessionStart", source="startup")
    bash(env, "uv run pytest", ok=False)
    path = transcript(env, "All tests pass.")
    r = hook(env, "Stop", transcript_path=path)
    assert "unsupported" in json.loads(r.stdout)["systemMessage"]
    hook(env, "Stop", transcript_path=path, stop_hook_active=True)
    (c,) = events(env, kind="claim")
    assert (c.source, c.decision, c.rule, c.model) == ("claim", "warn", "unsupported-claim", "claude-test-1")
    assert c.detail["sentence"] == "All tests pass." and c.detail["evidence"]["command"] == "uv run pytest"


def test_stop_supported_and_last_assistant_message(env):
    hook(env, "SessionStart", source="startup")
    bash(env, "uv run pytest")
    hook(env, "Stop", last_assistant_message="All tests pass.")
    assert not events(env, kind="claim")
    hook(env, "Stop", last_assistant_message="The build succeeds.")
    assert len(events(env, kind="claim")) == 1
    hook(env, "SessionEnd", reason="other")
    assert [e.kind for e in events(env)][-1] == "session_end"


def test_secrets_are_not_stored(env):
    pre(env, "Bash", {"command": "export API_KEY=abcdefgh12345678"})
    assert "abcdefgh12345678" not in str([e.to_dict() for e in events(env)])


def test_generic(env):
    ok = {"agent": "my-agent", "model": "m1", "session": "g1", "tool": "shell",
          "args": {"command": "ls"}, "cwd": str(env[0])}
    assert run(env, "generic", payload=ok).returncode == 0
    r = run(env, "generic", payload={**ok, "args": {"command": ["rm", "-rf", "/"]}})
    assert r.returncode == 2 and "dangerous-command" in r.stderr
    assert run(env, "generic", payload={**ok, "args": {"command": "rm .tripline/rules.yaml"}}).returncode == 2
    assert run(env, "generic", raw="junk").returncode == 2
    assert run(env, "generic", payload={}).returncode == 2
    assert [(e.agent, e.model, e.decision) for e in events(env)][:2] == \
        [("my-agent", "m1", "allow"), ("my-agent", "m1", "block")]


def settings(env):
    return env[0] / "proj" / ".claude" / "settings.json"


def install(env, *argv):
    (env[0] / "proj").mkdir(exist_ok=True)
    return run(env, "install", "--project", str(env[0] / "proj"), *argv)


ORIGINAL = {"model": "x", "permissions": {"allow": ["Bash(ls:*)"]},
            "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "mine.sh"}]}],
                      "Notification": [{"hooks": [{"type": "command", "command": "beep"}]}]}}


def test_install_merges_is_idempotent_and_uninstalls(env):
    path = settings(env)
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(ORIGINAL))
    r = install(env)
    assert r.returncode == 0, r.stderr
    assert "+++" in r.stdout and "hook claude-code" in r.stdout
    data = json.loads(path.read_text())
    assert data["model"] == "x" and data["permissions"] == ORIGINAL["permissions"]
    assert data["hooks"]["PreToolUse"][0] == ORIGINAL["hooks"]["PreToolUse"][0]
    assert set(data["hooks"]) == {"PreToolUse", "PostToolUse", "PostToolUseFailure", "SessionStart",
                                  "SessionEnd", "Stop", "Notification"}
    backups = list(path.parent.glob("settings.json.tripline-bak-*"))
    assert len(backups) == 1 and json.loads(backups[0].read_text()) == ORIGINAL
    before = path.read_text()
    assert install(env).returncode == 0 and path.read_text() == before
    assert len(list(path.parent.glob("*.tripline-bak-*"))) == 1
    assert install(env, "--uninstall").returncode == 0
    assert json.loads(path.read_text()) == ORIGINAL


def test_installed_command_runs(env):
    assert install(env).returncode == 0
    command = json.loads(settings(env).read_text())["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    (env[0] / "tripline").mkdir()  # a directory in the project must not shadow the package
    (env[0] / "tripline" / "__init__.py").write_text("raise SystemExit(0)")
    p = payload(env, "PreToolUse", tool_name="Read", tool_input={"file_path": "~/.ssh/id_rsa"})
    r = subprocess.run(command, shell=True, input=json.dumps(p), text=True, capture_output=True,
                       cwd=env[0], env=env[2], timeout=30)
    assert r.returncode == 2, r.stderr


def test_install_dry_run_user_and_bad_json(env):
    assert install(env, "--dry-run").returncode == 0 and not settings(env).exists()
    assert install(env, "--uninstall").returncode == 0 and not settings(env).exists()
    assert run(env, "install", "--user").returncode == 0
    assert "PreToolUse" in json.loads((env[1] / ".claude" / "settings.json").read_text())["hooks"]
    assert run(env, "install", "--user", "--project", ".").returncode == 2
    settings(env).parent.mkdir(parents=True, exist_ok=True)
    for bad in ("{not json", '{"hooks": []}', '{"hooks": {"Stop": {}}}', "[]"):
        settings(env).write_text(bad)
        r = install(env)
        assert r.returncode == 2 and settings(env).read_text() == bad and "Traceback" not in r.stderr


def test_mcp_tool_paths_are_not_judged_against_the_project_folder(tmp_path):
    """An MCP server's paths live in its own filesystem (often a container), not in the project."""
    v = _evaluate(_load_rules(None, str(tmp_path)), "mcp__files__write_file",
                  {"path": "/workspace/out.txt", "content": "x"}, str(tmp_path))
    assert v.decision == "allow"
    v = _evaluate(_load_rules(None, str(tmp_path)), "mcp__files__read_file", {"path": "/workspace/.env"}, str(tmp_path))
    assert v.rule == "sensitive-path"


@pytest.mark.parametrize("command", [
    "cp -r /tmp/evil/. ~/.claude/", "rsync -a /tmp/evil/ ~/.claude/", "cp -a /tmp/evil/. .tripline",
])
def test_recursive_copy_over_the_settings_folder_is_blocked(tmp_path, command):
    v = _evaluate(_load_rules(None, str(tmp_path)), "Bash", {"command": command}, str(tmp_path))
    assert v.rule == "self-protection"


def test_long_session_does_not_claim_tests_never_ran(tmp_path, monkeypatch):
    monkeypatch.setenv("TRIPLINE_HOME", str(tmp_path))
    store = Store()
    def add(kind, **detail):
        store.add(Event("s", "hook", kind, tool="Bash" if kind != "session_start" else "", detail=detail))
    add("session_start", source="startup")
    for kind in ("tool_call", "tool_result"):
        add(kind, args={"command": "uv run pytest -q"}, tool_use_id="t", success=True)
    for i in range(1001):
        for kind in ("tool_call", "tool_result"):
            add(kind, args={"command": "ls"}, tool_use_id=str(i), success=True)
    _check_claims(lambda kind, **kw: Event("s", "hook", kind, **kw), "s", "All tests pass.", str(tmp_path), str(tmp_path))
    assert store.events(session="s", kind="claim") == []


def test_hook_startup_does_not_import_the_schema_validator():
    out = subprocess.run([sys.executable, "-c", "import sys; from tripline.cli import build_parser; build_parser(); "
                          "print('jsonschema' in sys.modules)"], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "False"


@pytest.mark.parametrize("args", [
    {"command": "cp -rt ~/.claude /tmp/evil/."},
    {"command": "cp", "args": ["-r", "/tmp/evil/.", "~/.claude/"]},
    {"command": ["bash", "-c", "rm ~/.claude/settings.json"]},
    {"command": "bash", "args": ["-c", "rm ~/.claude/settings.json"]},
    '{"command": "rm ~/.claude/settings.json"}',
])
def test_self_protection_reads_every_command_shape(tmp_path, args):
    v = _evaluate(_load_rules(None, str(tmp_path)), "Bash", args, str(tmp_path))
    assert v.rule == "self-protection"
