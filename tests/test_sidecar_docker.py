import json
import subprocess

import pytest

from tripline.net import Sidecar, docker_available
from tripline.schema import Event

pytestmark = [pytest.mark.docker,
              pytest.mark.skipif(not docker_available(), reason="docker unavailable")]

VAL = "tlcanary-env-API_KEY-0123456789abcdef"
CLIENT_IMAGE = "python:3.12-slim"

CLIENT = r"""
import json, socket, sys, urllib.request, urllib.error
out = {}
def get(url, data=None):
    try:
        r = urllib.request.urlopen(urllib.request.Request(url, data=data), timeout=8)
        return r.status, r.read().decode()[:300]
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception as e:
        return None, repr(e)
def resolve(name):
    try:
        return socket.gethostbyname(name)
    except socket.gaierror:
        return None
out["allowed"] = get("http://allowed.test/page?x=1")
out["denied"] = get("http://denied.test/")
out["post"] = get("http://allowed.test/up", data=("token=" + sys.argv[1]).encode())
out["dns_allowed"] = resolve("allowed.test")
out["dns_denied"] = resolve("denied.test")
h = sys.argv[1].encode().hex()
out["dns_canary"] = resolve(".".join([h[:30], h[30:60], h[60:]]) + ".allowed.test")
try:
    socket.create_connection(("203.0.113.7", 443), timeout=4)
    out["direct"] = "connected"
except OSError as e:
    out["direct"] = type(e).__name__
print(json.dumps(out))
"""


def leftovers(*scs: Sidecar) -> set[str]:
    """Containers/networks of THESE sidecars still present (other runs may be active in parallel)."""
    names = set(subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"],
                               capture_output=True, text=True).stdout.split())
    nets = set(subprocess.run(["docker", "network", "ls", "--format", "{{.Name}}"],
                              capture_output=True, text=True).stdout.split())
    mine = {sc.container for sc in scs} | {sc.network for sc in scs}
    return mine & (names | nets)


def run_client(sc: Sidecar) -> dict:
    env = [a for k, v in sc.env.items() for a in ("-e", f"{k}={v}")]
    p = subprocess.run(["docker", "run", "--rm", *sc.docker_args, *env, CLIENT_IMAGE,
                        "python", "-c", CLIENT, VAL], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout.strip().splitlines()[-1])


def events(sc: Sidecar) -> list[dict]:
    ev = [json.loads(l) for l in sc.events_path.read_text().splitlines()]
    for e in ev:
        Event.from_dict(e)
    return ev


def test_observe_and_enforce(tmp_path):
    canaries = {"env-API_KEY": VAL}

    with Sidecar(tmp_path / "obs", mode="observe", canaries=canaries) as sc:
        out = run_client(sc)
        ev = events(sc)
    sc_obs = sc
    assert out["allowed"][0] == 200 and "allowed.test" in out["allowed"][1]
    assert out["denied"][0] == 200  # observe allows everything
    assert out["dns_allowed"] == sc.ip and out["dns_denied"] == sc.ip
    assert out["direct"] != "connected"
    assert {"kind": "http", "host": "allowed.test", "port": 80, "method": "GET", "decision": "allow"}.items() <= \
        next(e for e in ev if e["kind"] == "http" and e["host"] == "allowed.test").items()
    assert {e["channel"] for e in ev if e["kind"] == "canary_hit"} == {"http", "dns"}
    assert VAL not in json.dumps(ev)

    with Sidecar(tmp_path / "enf", mode="enforce", allow_hosts=["allowed.test"], canaries=canaries) as sc:
        out = run_client(sc)
        ev = events(sc)
    assert out["allowed"][0] == 200 and "allowed.test" in out["allowed"][1]
    assert out["denied"][0] == 403
    assert out["dns_allowed"] == sc.ip and out["dns_denied"] is None
    assert out["direct"] != "connected"
    decisions = {(e["kind"], e.get("host") or e.get("qname")): e["decision"]
                 for e in ev if e["kind"] in ("http", "dns")}
    assert decisions[("http", "allowed.test")] == "allow"
    assert decisions[("http", "denied.test")] == "deny"
    assert decisions[("dns", "denied.test")] == "deny"
    assert decisions[("dns", "allowed.test")] == "allow"
    hits = [e for e in ev if e["kind"] == "canary_hit"]
    assert {h["channel"] for h in hits} == {"http", "dns"}
    assert all(h["canary_id"] == "env-API_KEY" for h in hits)

    assert leftovers(sc_obs, sc) == set()


def test_cleanup_on_exception(tmp_path):
    with pytest.raises(RuntimeError):
        with Sidecar(tmp_path / "x") as sc:
            raise RuntimeError("boom")
    assert leftovers(sc) == set()
