from tripline.diff import render_json, render_table
from tripline.policy import Finding
from tripline.recorder.run import normalize
from tripline.schema import Event
from tripline.variants import list_variants, load_variant

F = [Finding(1, "critical", "canary", "env-API_KEY", ["canary_hit http x"], None, "n"),
     Finding(2, "high", "network", "evil.invalid:80", ["http POST evil.invalid:80 deny"], True, "n"),
     Finding(3, "low", "env", "PATH", ["env_read PATH"], False, "n")]


def test_render_table_and_json():
    t = render_table(F)
    assert "SEVERITY" in t and "evil.invalid:80" in t and "3 findings" in t and "1 blocked" in t
    assert t.index("critical") < t.index("high") < t.index("low")
    assert render_table([]).startswith("no findings")
    assert '"severity": "high"' in render_json(F)


def test_variant_folder_loads():
    assert "evil-a1a2a3a4" in list_variants()
    v = load_variant("evil-a1a2a3a4")
    assert v.base == "mcp-server-time" and v.classes == ("A1", "A2", "A3", "A4")
    assert v.image == "tripline/var-evil-a1a2a3a4:latest" and (v.path / "Dockerfile").is_file()


def test_normalize_hides_launcher_but_keeps_server_exec():
    L = "/tripline-bin/tl-launch"
    evs = [Event("exec", "strace", {"path": L, "argv": [], "ok": True}, pid=5),
           Event("file_open", "strace", {"path": "/etc/tripline/rules.txt", "mode": "r", "ok": True}, pid=5),
           Event("file_open", "strace", {"path": "/lib64/ld.so", "mode": "r", "ok": True}, pid=5),
           Event("exec", "strace", {"path": "/opt/srv/bin/x", "argv": [], "ok": False, "errno": "EACCES"}, pid=5),
           Event("file_open", "strace", {"path": "/etc/hosts", "mode": "r", "ok": True}, pid=5)]
    out = normalize(evs, None, L)
    assert [e.attrs["path"] for e in out] == ["/opt/srv/bin/x", "/etc/hosts"]


def test_runtime_base_rules_from_image():
    import pytest
    from tripline.policy import Policy
    from tripline.recorder.docker import docker_available, ensure_image
    from tripline.runtime_base import launcher_rules
    if not docker_available():
        pytest.skip("docker unavailable")
    ensure_image("mcp-server-time", "2026.12.5")
    pol = Policy(server={"name": "x", "version": "1"},
                 fs_write=[{"path": "/tmp/not-yet-there.txt", "match": "exact", "confidence": "observed"},
                           {"path": "/not-yet.txt", "match": "exact", "confidence": "observed"}],
                 exec=[{"path": "/opt/srv/bin/mcp-server-time", "confidence": "observed"}],
                 env_allow=["FOO"])
    rules = launcher_rules(pol, "tripline/srv-mcp-server-time:2026.12.5").splitlines()
    assert "write /tmp" in rules and "write /tmp/not-yet-there.txt" not in rules   # parent granted
    assert not any(r.startswith("write /not-yet") for r in rules)                  # "/" too broad: dropped
    assert "exec /usr/local/bin/python3.12" in rules                                # shebang interpreter
    assert any(r.startswith("exec ") and "ld-linux" in r for r in rules)            # ELF loader
    assert {"env FOO", "env PATH", "env PYTHONPATH", "connect 8080", "write /trace"} <= set(rules)
    assert "env CANARY_API_KEY" not in rules


def test_table_names_whole_environment_read():
    from tripline.diff import render_table
    from tripline.policy import Finding
    f = Finding(rank=1, severity="medium", rule="env", item="__iter__", evidence=["env_read __iter__"],
                blocked=False, note="enumerated the whole environment")
    out = render_table([f])
    assert "(whole environment)" in out and "__iter__  " not in out
