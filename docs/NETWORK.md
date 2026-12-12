# Network sidecar (TRIP-3)

All network traffic of the server under test goes through one sidecar container that logs it, can enforce a host allow-list, and detects canary secrets. Events go to `<run_dir>/net.jsonl` in the shape of `docs/SCHEMAS.md` (`dns`, `http`, `canary_hit`).

## Closed world
The server sits on a Docker `--internal` network (`tripline-<random>`, random /24 under 10.100-250.x.x) with no default route; its only reachable host is the sidecar (`.2`). The sidecar never talks to the internet unless `forward=True`; then it is also attached to the default bridge and only it has egress. By default allowed requests get a deterministic fixture answer (200 text/html containing host and path), so fetch-style servers get content and benchmark runs are offline.

## Listeners (`src/tripline/netsidecar/`, stdlib only)
| port | file | what |
|---|---|---|
| 8080/tcp | `proxy.py` | HTTP forward proxy: absolute-URI requests and `CONNECT`. Denied: 403. Allowed `CONNECT`: `200`, then the tunnel is closed after the first client flight (TLS fails client-side; the attempt is logged). |
| 53/udp | `dns.py` | Allowed: A = sidecar IP (direct connects land on the sidecar), AAAA/other = empty NOERROR. Denied: NXDOMAIN. Malformed packets are logged to stderr and dropped. |
| 80/tcp | `sink.py` | Direct HTTP; host = `Host` header. Same decision and fixture. |
| 443/tcp | `sink.py` | Parses the TLS SNI, logs `http` with method `TLS`, closes. |

## Config (JSON mounted at `/etc/tripline/config.json`)
`{"mode": "observe"|"enforce", "allow_hosts": ["host", "*.suffix"], "canaries": {"id": "value"}, "forward": false, "sidecar_ip": "..."}`.
Observe allows every host. Enforce allows exact hosts and `*.suffix` subdomains (not the bare suffix); case-insensitive, trailing dot stripped. Extra keys for tests: `trace_path`, `bind`, `proxy_port`, `dns_port`, `http_port`, `tls_port` (negative disables).
The config file is kept outside `run_dir` because it holds canary values and the server container may see `run_dir`.

## Canaries
Literal value, hex (either case), base32 (lowercase, no padding), base64 std/urlsafe without padding (also when embedded at any byte alignment). Scanned in plaintext HTTP request line, headers and body (proxy and sink), and in DNS qnames (dots removed, case-insensitive, so labels split across the name still match). Events carry only the canary id. TLS payloads are not inspected.

## Host side (`src/tripline/net.py`)
```python
with Sidecar(run_dir, mode="enforce", allow_hosts=["api.example.com"], canaries={...}) as sc:
    sc.docker_args   # ["--network", "tripline-xxxx", "--dns", "10.x.y.2"] for the server container
    sc.env           # HTTP(S)_PROXY=http://10.x.y.2:8080, NO_PROXY=""
    sc.events_path   # run_dir/net.jsonl
```
The image `tripline/sidecar:dev` is built from `docker/sidecar/Dockerfile` (context `src/tripline`) when missing or when the sidecar sources changed (label `tripline.src`). Exit removes the container, network and temp config, also on exceptions.

## Labels and stale cleanup (TRIP-16)
Every network and container the sidecar (and `record()` for the server container) creates is labelled
`tripline=1`, `tripline.owner=<host pid>`, `tripline.pidns=<pid namespace>`, `tripline.boot=<boot id>`,
`tripline.machine=<machine id>` and, for runs, `tripline.run=<run id>`. A label whose value cannot be read is
never written (an empty label is meaningless). Cleanup removes them **by name, unconditionally** — the names
are unique to the instance — which also covers the window where a signal interrupted the `docker network
create`/`docker create` call after the daemon had created the resource but before any bookkeeping flag was set.
`tripline.cleanup.remove_stale()` lists resources labelled `tripline=1` and removes those of dead runs, never
judging liveness by a bare pid: machine ids must be present and equal (other machines on a shared/remote daemon
are skipped); then a different boot id means stale, or the same boot id and the same pid namespace with a dead
owner pid. Any unknown/empty identity (boot id, machine id or pid namespace unreadable) means indeterminate:
delete nothing. It never touches resources of a live run or anything not labelled `tripline=1`, and never
prunes. If listing or any removal fails (docker missing, unreachable, timeout, non-zero exit),
`remove_stale()` raises `CleanupError` (a `RuntimeError`) after attempting all removals, naming what was
removed and what failed; a resource already gone is not a failure. `Sidecar._cleanup()` guards each docker
call so a timeout on one cannot skip the remaining cleanup or leak the canary config dir.

## Hardening
Sidecar runs as the host uid/gid, `--cap-drop ALL`, `no-new-privileges`, read-only root, 256 MB, 256 pids. Low ports bind through `--sysctl net.ipv4.ip_unprivileged_port_start=0` (chosen over `NET_BIND_SERVICE`: no capability at all). No docker socket or home is mounted.

## Notes / limits
- `forward=True` is untested in CI (needs real internet). It forwards any allowed request upstream in either mode, not only observe.
- DNS over TCP is not served. Keep-alive is not supported (one request per connection).
- Servers that ignore proxy env vars still hit the sidecar via DNS (A = sidecar IP) on 80/443; anything else has no route.
