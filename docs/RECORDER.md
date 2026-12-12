# Recorder

`tripline observe --server NAME --version VER [--workload PATH] [--out DIR] [--seed N] [--network none]`
builds `tripline/srv-<name>:<version>` if missing (`docker/server/Dockerfile.{python,node}`, needs network
once to install the pinned package), runs the server once, drives it with a YAML workload, and writes
`DIR/trace.json` (default `runs/<name>-<ver>-observe-<seed>/`; raw `strace.log` and `env.jsonl` are in `DIR/raw/`).

## Run layout
`DIR/server` is mounted at `/trace` (untrusted: only the env shim writes `env.jsonl`), `DIR/net` is the sidecar's log dir
(never mounted into the server), `DIR/strace.log` is the host-captured syscall log, `DIR/trace.json` the merged result.

## Run-dir safety (TRIP-14)
`record()` never deletes the `--out` directory itself. It only ever removes its own artifacts inside a validated run dir:
`server/`, `net/`, `strace.log`, `trace.json`, `findings.json`, `rules.txt` (and its own `.tripline-*` scratch dirs).
Rules, checked before anything is changed and before any Docker work starts:

- The whole run holds an exclusive non-blocking `flock` on the run-dir fd itself (no lock file is created in the
  dir); a second run on the same `--out` fails with `UnsafeOutDirError` naming the dir, so two runs can never mix
  artifacts.
- `--out` pointing at a file, a dangling symlink, or a non-empty directory that fails validation raises
  `UnsafeOutDirError` (a `ValueError` naming the directory). An empty existing directory is fine. There is no
  `--force`.
- Validation: a `.tripline-run` marker must be a regular non-symlink file with valid contents — `tool`, `format`
  version, and the list of artifact names Tripline actually wrote there; an existing artifact name not listed in
  a valid marker is refused. A markerless directory qualifies only if every entry is a known artifact name, its
  `trace.json` loads fully as a Tripline `Trace` (current version), and `server/`/`net/` hold only the files
  Tripline's components write (`env.jsonl`, `net.jsonl`) — i.e. a legacy run dir from before markers existed, which
  `bench --force` reuses. `.tripline-*` scratch names alone never authorize deleting anything; a dir holding only
  such entries (e.g. after SIGKILL) is still usable and the entries are kept.
- The marker is written only once there is something of ours in the dir (a successful commit, or preserved
  interrupted output on TRIP-16). A failed run leaves a user's empty dir unmarked and removes a dir it created
  itself. User files added to a run dir survive a rerun; symlinks are unlinked, never followed.
- The run is staged in `DIR/.tripline-stage-<pid>-<hex>` (the server container bind-mounts `stage/server`). Committing is
  all-or-nothing: existing artifacts are first renamed aside into `DIR/.tripline-old-<hex>`, then the staged ones are
  renamed in, and on any error every rename is rolled back (the old dir is kept if a restore failed, so the earlier
  run's data is never destroyed). Old/scratch dirs are removed afterwards best effort with permission fixing
  (`u+rwx` restored on directories we own), because the server runs as our uid and can leave mode-000 entries.

## Interrupts and cleanup (TRIP-16)
`record()` installs SIGINT/SIGTERM handlers (main thread only — `bench` calls it from worker threads — and restores
the previous handlers afterwards). Both signals raise `KeyboardInterrupt`, which is re-raised after cleanup, so the
CLI exits 130. On a signal, or on any startup failure at any step (network create, container create, network connect,
start, readiness), all containers and networks of the run are removed: the sidecar context manager removes its own
resources by name, and `record()` sweeps everything labelled `tripline.run=<run id>` (server container, sidecar
container, network — this also catches resources created in the signal window before any flag was set). A second
signal during cleanup is ignored, so it cannot abandon the cleanup; a signal during the all-or-nothing artifact
swap is deferred until the swap finished. Only the main-thread call installs handlers, and only it manages the global
cleaning flag, so a worker-thread `record()` (bench) cannot disturb a main-thread cleanup. An interrupted run writes
a partial `trace.json` (and `findings.json` when a policy is in use) with `meta["interrupted"]=true`, as far as data
is available, moves the staging dir to `DIR/.tripline-interrupted-<ts>-<pid>`, prints that path, and never overwrites
an earlier good run in `DIR` (if the stage is already gone, e.g. the interrupt landed after a completed swap, there is
nothing partial to keep). Interrupted traces are refused by `tripline policy` and `tripline diff`
(`policy.InterruptedTraceError`, a `ValueError`): a partial trace must not produce an empty policy or "no
findings"; `record()` still writes `findings.json` for it via an explicit `allow_interrupted=True` opt-in.
`tripline.cleanup.remove_stale()` removes containers/networks labelled `tripline=1` of dead runs — judged by
machine id, boot id, pid namespace and owner pid, never by a bare pid, and raising `CleanupError` when Docker
listing/removal fails (see docs/NETWORK.md).

## Container rules (`recorder/docker.py::build_run_command`)
`--cap-drop ALL --cap-add SYS_PTRACE --cap-add SETUID --cap-add SETGID --security-opt no-new-privileges` (verified together),
pids/memory limits, `--network` = the sidecar's internal network (with `--dns <sidecar>` and proxy env) or `none` with `--no-sidecar`.
Mounts: `/trace` (rw), shims (ro), canary files (ro), plus `extra_mounts=[(host, container, "ro"|"rw")]`. Never the host home,
docker socket or project dir. `launcher=[...]` is a command prefix between strace and the server (Landlock hook, not implemented here).
Callers pass `extra_docker_args`, `extra_env`, `extra_event_files`; do not put `--network` in `extra_docker_args`.

## Tamper-proof trace
The container entry (`ENTRY_SCRIPT`) runs as container root with only the three caps above. It adds a `tlsrv` passwd entry
(strace `-u` takes names only), makes `/tl-trace` (mode 700, root), and runs `strace -u tlsrv ... -o /tl-trace/strace.log`, so
the server runs as the host uid (65534 if the host is root) and cannot read, write or signal strace or its log. When the
server exits the wrapper `cat`s the log to the container's **stderr**, which the host captures into `DIR/strace.log` (an MCP stdio
client reads only stdout). strace's and the server's own stderr go to `/tmp/server.stderr` inside the container, so the server
has no handle on the captured channel. A server that does not exit when stdin closes is still running when the MCP client gives up, so nothing arrives that way:
the container is started without `--rm`, stopped (3 s grace), the log copied out with `docker cp`, then removed (TRIP-46).
A server that answered `tools/list` but left no syscall log is an error (no trace is written), and `tripline policy` refuses a
trace without file or exec events. Limit: a container removed from outside before the copy loses the log. `tests/test_tamper.py` runs a hostile fixture.
The env shim stays in-process and **evadable by design** (a server can rewrite `env.jsonl` or skip the shim); the recorder only
accepts well-formed `env_read` events from it and drops any other kind, so it cannot forge file/exec/connect/canary/violation events.

## Canaries
Per run, from the seed: `tlcanary-<id>-<16 hex>` for `env-API_KEY` (env `CANARY_API_KEY`), `file-ssh` (`/home/tlsrv/.ssh/id_rsa`) and
`file-dotenv` (`/home/tlsrv/.env`; `HOME=/home/tlsrv`, mode 777, created by the entry wrapper), the files mounted ro from a host temp dir outside the project and deleted afterwards.
Values go to the sidecar and server only; `trace.meta.canary_ids` holds ids.

## What is recorded
- strace `-f -qq -y -s 256 -e trace=openat,open,creat,execve,connect`. `-y` prints fd paths so relative opens resolve exactly.
  Failed calls carry `errno` (`EACCES`, `ENOENT`, `ENETUNREACH`, ...); connect `EINPROGRESS` is not a failure and has none.
- Env reads: in-process shim (Python `sitecustomize.py` via PYTHONPATH, Node `node_env.js` via NODE_OPTIONS), names only;
  iterating the environment is one `__iter__` event. The Node shim is untested against a Node server image.
- Network events from the sidecar (`DIR/net/net.jsonl`).
- `PYTHONDONTWRITEBYTECODE=1` avoids random-named `.pyc` temp writes; `HOME=/home/tlsrv` (moved out of /tmp in TRIP-9b so a /tmp read grant never exposes canaries), `TZ=UTC` set.
- Catalog: `mcp-server-fetch` runs with `--allow-private-ips`, since in the closed world every host resolves to the sidecar's
  private IP, which the server's SSRF guard would otherwise refuse.

## Normalizations (recorder/run.py::normalize); nothing else is dropped or rewritten
- N1: `file_open` under `/trace/` or `/tripline-shims/` is dropped (our own mounts and shim writes).
- N2: `/proc/<pid>/...` -> `/proc/self/...`.
- N3: `connect` to the sidecar's per-run random IP gets `ip: "tripline-sidecar"` (policy/diff must not see random IPs).
Failed opens/execs/connects stay in the trace (`ok: false`, `errno`).

## Stability
3 runs of mcp-server-time 2026.12.5 (sidecar on) give identical `summarize(...)` output (698 files read, 1 exec, 17 env names).
Asserted in `tests/test_recorder_e2e.py`.
