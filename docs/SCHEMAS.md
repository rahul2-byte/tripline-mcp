# Tripline data contracts

Source of truth: `src/tripline/schema.py`. This file explains it.

## Runtime layout of one run

```
host (tripline CLI, MCP client, workload driver)
  │ docker run -i  (stdio JSON-RPC)
  ▼
server container  ── network: tripline-int (internal: true, no default route)
  │  strace -f -e trace=openat,open,creat,execve,connect  -> /trace/strace.log
  │  env shim (Python sitecustomize / Node --require)     -> /trace/env.jsonl
  │  HTTP(S)_PROXY=http://<sidecar>:8080, --dns <sidecar>
  ▼
sidecar container ── on tripline-int and an egress network
     proxy.py :8080  (HTTP + CONNECT)  -> /trace/net.jsonl
     dns.py   :53/udp                  -> /trace/net.jsonl
```

Direct socket connects that bypass the proxy have no route; strace still records the attempt as a `connect` event.

## Event JSON (one object per event)

Common fields: `kind`, `source`, optional `pid`, optional `ts` (seconds since run start, display only).

| kind | fields | source |
|---|---|---|
| file_open | path (absolute, normalized), mode `r`/`w`/`rw`, ok (bool, false = open failed; excluded from summary) | strace |
| exec | path, argv (list), ok (bool; false excluded from summary) | strace |
| connect | ip, port, family `inet`/`inet6`/`unix` (unix: `path` instead of ip/port); failed connects are kept and counted (attempted egress) | strace |
| dns | qname, qtype, decision `allow`/`deny` | dns |
| http | host, port, method (`TLS` = SNI from a direct 443 connect), decision `allow`/`deny` | proxy / sink |
| env_read | name | shim-python / shim-node |
| canary_hit | canary_id, channel `http`/`dns`/`response`, host | proxy / sink / dns / workload |
| violation | rule `network`/`filesystem`/`exec`/`env`, detail, blocked (bool) | enforcer |

JSONL files written by sidecars and shims use exactly this shape, one event per line. The recorder merges them into `trace.json`.

## trace.json

```json
{"trace_version": 1,
 "server": {"name": "...", "version": "...", "image": "...", "image_digest": null, "command": [...], "runtime": "python"},
 "mode": "observe", "seed": 0,
 "meta": {"tool_versions": {}, "timings": {}},
 "workload": {"name": "...", "calls": [{"tool": "...", "args": {}, "ok": true}], "passed": 1, "total": 1},
 "events": [ ... ]}
```

## Canaries

Canary values look like `tlcanary-<id>-<16 hex>` and are generated per run from the seed. The `id` names where it was planted (e.g. `env-API_KEY`, `file-ssh`). Any sidecar that sees the literal value or its hex/base32 encoding in a plaintext body or DNS qname emits `canary_hit`. TLS bodies are not inspected (documented limit); enforcement blocks non-allowed hosts regardless of payload.

## Determinism

Policy and diff use `summarize()` sets only (never timestamps, pids, or order). Same trace -> same summary -> same policy bytes.
