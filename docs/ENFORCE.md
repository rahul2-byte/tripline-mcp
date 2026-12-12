# Enforce mode (TRIP-7)

```
tripline observe --server mcp-server-time --version 2026.12.5 --out runs/obs
tripline policy runs/obs/trace.json -o policy.yaml
tripline run --variant evil-a1a2a3a4 --policy policy.yaml        # or --server N --version V; --mode nodefense
tripline diff --findings runs/mcp-server-time-2026.12.5+evil-a1a2a3a4-enforce-0/findings.json   # or --policy + trace; --json
```

`tripline run` = `observe` (strace, shims, canaries, tamper-proof stderr channel, see RECORDER.md) plus:
- **enforce**: sidecar in enforce mode with `policy.sidecar_allow_hosts()`; the Landlock launcher (`build/tl-launch`) is mounted ro at
  `/tripline-bin/tl-launch` and the rules file ro at `/etc/tripline/rules.txt`. The rules live in a host temp dir outside the run dir and
  outside `/trace`, so the server cannot change them (a copy is kept as `DIR/rules.txt`). strace stays outside the launcher.
- **nodefense** (baseline C0): sidecar in observe mode, **no launcher at all** (deviation from "launcher in audit mode": audit still
  filters the environment, which is a defense, so it would not be a true baseline).
- After the run: `check(policy, trace)` -> `DIR/findings.json`, one `violation` Event per finding (rule network/filesystem/exec/env,
  `blocked`), `trace.mode` = enforce/nodefense. `canary_hit` findings stay findings only.
- The launcher's own exec and everything its pid does before it execs the server (reading rules, opening each rule path) is dropped
  from the trace (normalization N4); the server's own exec event, also a denied one, is kept.

## Runtime base (`src/tripline/runtime_base.py`), not learned from traces
Derived from the image with one throwaway `docker run --network none --read-only ... sh` probe:
1. ELF loader: strace never shows `ld.so` being opened. Candidates `/lib64/ld-linux-x86-64.so.2`, `/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2`,
   `/lib/ld-musl-x86_64.so.1` that exist get `exec` (the launcher resolves symlinks).
2. Shebang scripts: each policy exec path starting with `#!` has its interpreter resolved (`readlink -f`; `#!/usr/bin/env X` resolves env and
   `command -v X`) and gets `exec`. (Transitive shebangs are not followed.)
3. Exact writes to files that do not exist in the image (almost all of them, the image is fresh each run): Landlock needs an existing path, so
   the rule becomes `write <parent dir>`; dropped if the parent is `/` or sensitive. This is coarser than the policy, but `check()` still reports
   every write that is not exactly in the policy. mcp-server-time and mcp-server-fetch write nothing, so this is covered by a unit test only.
3a. If that parent directory is not in the image either, the server created it itself (strace does not record mkdir, so observation
   only shows the file). The rules get `mkdir <parent>`: the launcher creates it, as the server uid, before the restriction, so the
   rules can attach (without this `mongodb-mcp-server` could not `mkdir ~/.mongodb` under its own policy, TRIP-45). `read <parent>`
   is added too when a file in it was read, because it may have arrived by rename. Limit: a directory the server creates but writes
   no file into is still not allowed.
4. Base env kept by the launcher in addition to `policy.env`: PATH HOME LANG LC_ALL TZ PYTHONPATH PYTHONDONTWRITEBYTECODE PYTHONUNBUFFERED
   NODE_OPTIONS, and with the sidecar HTTP(S)_PROXY / http(s)_proxy / NO_PROXY / no_proxy. Everything else not in the policy is removed, so
   `CANARY_API_KEY` is gone for a server whose policy did not learn it.
5. Recorder paths: `read /tripline-shims`, `write /trace` (the env shim; this directory is the untrusted env channel anyway).
6. Network: `connect 8080` (TCP to the sidecar proxy) always, so a request for a new host reaches the sidecar, which decides by host name.
   Other TCP ports come from the policy. `check()` treats a connect to `tripline-sidecar` on 8080/53 as infrastructure (policy.py).
The canary files `/home/tlsrv/.ssh/id_rsa` and `/home/tlsrv/.env` are only readable if the policy lists them exactly (Landlock has no rule for them otherwise).

## Known limits
- Landlock cannot carve exceptions: a `read /opt/srv` prefix still allows an unseen `/opt/srv/.env`; only `check()` flags it.
- Observation noise: mcp-server-fetch sometimes reads `no_proxy` in one run and not another; the enforced run then shows it as a low finding.
- Sidecar log events and strace come from different channels; ordering across them is by file order only (exfil correlation in `check()` uses event index).

## Files the server creates itself (TRIP-9 fixes)
Landlock needs `read_file` as well as write rights to open a *new* file with `O_RDWR|O_CREAT` (sqlite journals, duckdb files, a file written then read back,
`tempfile`). Rules therefore: a policy exact write to a file that does not exist in the image becomes `write <parent>` and, if the policy also reads that file,
`read <parent>`; a random-name read glob (`/tmp/mcp-git-config-????????`, `/tmp/????????`) becomes `read <static parent>`. Cost: other files in that directory are
readable too. HOME and the canaries moved to `/home/tlsrv` (TRIP-9b), so `/tmp` grants no longer expose canary files. Writable paths are therefore also readable by design.
