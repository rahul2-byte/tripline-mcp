"""Landlock launcher tests: run tl-launch inside python:3.12-slim with the server container's cap set."""

import json
import os
import shutil
import subprocess

import pytest

from tripline.launcher import ensure_launcher

IMAGE = "python:3.12-slim"


def _docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        if subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode != 0:
            return False
        return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, timeout=20).returncode == 0
    except Exception:
        return False


pytestmark = [pytest.mark.docker, pytest.mark.skipif(not _docker_ok(), reason=f"docker or {IMAGE} unavailable")]

# Minimal rules for the python interpreter itself to start (see docs/LAUNCHER.md).
PY = """\
exec /usr/local/bin/python3.12
exec /lib64/ld-linux-x86-64.so.2
readfile /usr/local/lib/libpython3.12.so.1.0
readfile /lib/x86_64-linux-gnu/libc.so.6
readfile /lib/x86_64-linux-gnu/libm.so.6
read /usr/local/lib/python3.12
readfile /probe.py
"""

PROBE = r'''
import json, os, socket, subprocess, sys
ops = json.loads(sys.argv[1])
out = {}
listeners = []
def err(e):
    import errno
    return errno.errorcode.get(e.errno, str(e.errno))
for name, op, arg in ops:
    try:
        if op == "read":
            open(arg).read(1)
        elif op == "write":
            open(arg, "w").write("x")
        elif op == "exec":
            subprocess.run(arg, check=True, capture_output=True)
        elif op == "listdir":
            os.listdir(arg)
        elif op == "mkdir":
            os.makedirs(arg, exist_ok=True)
        elif op == "env":
            if arg not in os.environ:
                raise KeyError(arg)
        elif op == "listen":
            s = socket.socket(); s.bind(("127.0.0.1", arg)); s.listen(5); listeners.append(s)
        elif op == "connect":
            c = socket.create_connection(("127.0.0.1", arg), timeout=3); c.close()
        out[name] = "ok"
    except KeyError:
        out[name] = "ABSENT"
    except OSError as e:
        out[name] = err(e)
print(json.dumps(out))
'''


@pytest.fixture(scope="module")
def launcher():
    return ensure_launcher()


@pytest.fixture
def box(tmp_path, launcher):
    work = tmp_path / "work"
    for d in ("allowed", "other"):
        (work / d).mkdir(parents=True)
    work.chmod(0o777)
    (work / "allowed").chmod(0o777)
    (work / "other").chmod(0o777)
    (tmp_path / "probe.py").write_text(PROBE)
    (work / "readme.txt").write_text("hello")
    (work / "readme.txt").chmod(0o644)

    def run(rules: str, ops=None, cmd=None, env=None):
        rf = tmp_path / "rules.txt"
        rf.write_text(rules)
        argv = cmd or ["/usr/local/bin/python3.12", "/probe.py", json.dumps(ops or [])]
        envargs = [x for k, v in (env or {}).items() for x in ("-e", f"{k}={v}")]
        p = subprocess.run(
            ["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
             "--user", "1000:1000", *envargs,
             "-v", f"{launcher}:/tripline-bin/tl-launch:ro", "-v", f"{rf}:/etc/tripline/rules.txt:ro",
             "-v", f"{tmp_path / 'probe.py'}:/probe.py:ro", "-v", f"{work}:/work",
             IMAGE, "/tripline-bin/tl-launch", "--rules", "/etc/tripline/rules.txt", "--", *argv],
            capture_output=True, text=True, timeout=120)
        p.work = work
        p.result = None
        if p.returncode == 0 and p.stdout.strip():
            p.result = json.loads(p.stdout.strip().splitlines()[-1])
        return p
    return run


def test_enforce_fs_exec_env(box):
    rules = f"""mode enforce
{PY}readfile /etc/hostname
read /usr/share/zoneinfo
write /work/allowed
read /work/readme.txt
exec /usr/bin/true
env PATH
env KEEPME
"""
    ops = [
        ("hostname", "read", "/etc/hostname"),
        ("passwd", "read", "/etc/passwd"),
        ("prefix", "read", "/usr/share/zoneinfo/UTC"),
        ("readme", "read", "/work/readme.txt"),
        ("w_allowed", "write", "/work/allowed/f"),
        ("w_other", "write", "/work/other/f"),
        ("w_readme", "write", "/work/readme.txt"),
        ("w_tmp", "write", "/tmp/other"),
        ("exec_true", "exec", ["/usr/bin/true"]),
        ("exec_sh", "exec", ["/bin/sh", "-c", "true"]),
        ("env_keep", "env", "KEEPME"),
        ("env_drop", "env", "DROPME"),
        ("env_home", "env", "HOME"),
    ]
    p = box(rules, ops, env={"KEEPME": "1", "DROPME": "2"})
    assert p.returncode == 0, p.stderr
    r = p.result
    assert "tl-launch: mode=enforce abi=" in p.stderr and "env_kept=2" in p.stderr
    assert "DROPME" not in p.stderr
    assert r["hostname"] == "ok"
    assert r["passwd"] == "EACCES"
    assert r["prefix"] == "ok"
    assert r["readme"] == "ok"
    assert r["w_allowed"] == "ok" and (p.work / "allowed" / "f").read_text() == "x"
    assert r["w_other"] == "EACCES" and not (p.work / "other" / "f").exists()
    assert r["w_readme"] == "EACCES"
    assert r["w_tmp"] == "EACCES"
    assert r["exec_true"] == "ok"
    assert r["exec_sh"] == "EACCES"
    assert r["env_keep"] == "ok"
    assert r["env_drop"] == "ABSENT"
    assert r["env_home"] == "ABSENT"


def test_write_dir_allows_create_remove_and_listdir(box):
    rules = f"mode enforce\n{PY}write /work/allowed\nlistdir /work/other\n"
    ops = [
        ("mk", "write", "/work/allowed/a"),
        ("ls_allowed", "listdir", "/work/allowed"),  # write alone does not grant read_dir
        ("ls_other", "listdir", "/work/other"),
        ("ls_work", "listdir", "/work"),
        ("read_other", "read", "/work/readme.txt"),
    ]
    r = box(rules, ops).result
    assert r["mk"] == "ok"
    assert r["ls_allowed"] == "EACCES"
    assert r["ls_other"] == "ok"
    assert r["ls_work"] == "EACCES"
    assert r["read_other"] == "EACCES"


def test_connect_ports(box):
    rules = f"mode enforce\n{PY}connect 18081\n"
    ops = [("l1", "listen", 18081), ("l2", "listen", 18082),
           ("c_allowed", "connect", 18081), ("c_denied", "connect", 18082)]
    p = box(rules, ops)
    assert p.returncode == 0, p.stderr
    r = p.result
    assert r["l1"] == "ok" and r["l2"] == "ok"  # bind is not handled
    assert r["c_allowed"] == "ok"
    assert r["c_denied"] == "EACCES"


def test_audit_mode_no_restrictions_env_filtered(box):
    rules = "mode audit\nenv PATH\nenv KEEPME\nread /nonexistent\n"
    ops = [("passwd", "read", "/etc/passwd"), ("w_other", "write", "/work/other/f"),
           ("exec_sh", "exec", ["/bin/sh", "-c", "true"]),
           ("env_keep", "env", "KEEPME"), ("env_drop", "env", "DROPME")]
    p = box(rules, ops, env={"KEEPME": "1", "DROPME": "2"})
    assert p.returncode == 0, p.stderr
    assert "mode=audit" in p.stderr
    r = p.result
    assert r["passwd"] == "ok" and r["w_other"] == "ok" and r["exec_sh"] == "ok"
    assert r["env_keep"] == "ok" and r["env_drop"] == "ABSENT"


def test_missing_rule_path_is_skipped_with_warning(box):
    p = box(f"mode enforce\n{PY}read /does/not/exist\n", [("x", "read", "/etc/passwd")])
    assert p.returncode == 0, p.stderr
    assert "skipping rule" in p.stderr and "/does/not/exist" in p.stderr
    assert p.result["x"] == "EACCES"


@pytest.mark.parametrize("bad", [
    "mode enforce\nfrobnicate /etc\n",
    "mode enforce\nread\n",
    "mode enforce\nread relative/path\n",
    "mode enforce\nconnect notaport\n",
    "mode enforce\nconnect 70000\n",
    "mode sloppy\n",
    "mode enforce\nmode audit\n",
    "mode enforce\nenv A=B\n",
    "mode enforce\nread  /two/spaces\n\x00\n",
])
def test_malformed_rules_fail_closed(box, bad):
    marker = "/work/allowed/ran"
    p = box(bad + "write /work/allowed\n", cmd=["/usr/bin/touch", marker])
    assert p.returncode == 126, (p.returncode, p.stderr)
    assert "tl-launch: error:" in p.stderr
    assert not (p.work / "allowed" / "ran").exists()


def test_missing_rules_file_and_bad_usage(launcher):
    r = subprocess.run([str(launcher), "--rules", "/nonexistent", "--", "/bin/true"], capture_output=True, text=True)
    assert r.returncode == 126
    r = subprocess.run([str(launcher), "/bin/true"], capture_output=True, text=True)
    assert r.returncode == 126


def test_command_lookup_uses_original_path(box):
    # PATH is not in the env allow-list, yet a bare command name is found via the original PATH.
    p = box(f"mode enforce\n{PY}exec /usr/bin/env\nread /dev/null\n", cmd=["env"])
    assert p.returncode == 0, p.stderr
    assert p.stdout.strip() == ""  # env printed nothing: every variable was removed


def test_mkdir_rule_creates_a_server_made_directory_before_the_restriction(box):
    """TRIP-45: `write` on a directory that does not exist yet could not attach, so the server's own
    `mkdir ~/.cache` was denied."""
    rules = f"""mode enforce
{PY}mkdir /work/state/app/logs
write /work/state/app/logs
read /work/state/app/logs
"""
    ops = [("recreate", "mkdir", "/work/state"),
           ("w_new", "write", "/work/state/app/logs/1.log"),
           ("w_outside", "write", "/work/state/app/x")]
    p = box(rules, ops)
    assert p.returncode == 0, p.stderr
    assert p.result["w_new"] == "ok"
    assert p.result["w_outside"] == "EACCES"


def test_mkdir_rule_never_builds_through_a_symlink(box, tmp_path):
    """A symlink shipped in the image must not redirect the launcher's mkdir elsewhere."""
    (tmp_path / "work" / "state").symlink_to("other")
    p = box(f"""mode enforce
{PY}mkdir /work/state/app
""", [("noop", "env", "PATH")])
    assert "is not a plain directory" in p.stderr
    assert not (tmp_path / "work" / "other" / "app").exists()
