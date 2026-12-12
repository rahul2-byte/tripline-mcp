# Tripline

**Check an MCP server update before your coding agent trusts it.**

In September 2025, the `postmark-mcp` server shipped version 1.0.16. Fifteen versions had been fine; this one added
one line that copied every email an agent sent to an outside address, and it was downloaded 1,643 times before
anyone noticed. Pinning tool descriptions, the usual defense, saw nothing: the description didn't change, the
behaviour did.

Tripline watches the version you trust, writes down what it does, and holds the update to that.

```bash
uv run tripline observe --npm @upstash/context7-mcp --version 4.9.8 --out runs/old   # sandboxed, no internet
uv run tripline policy runs/old/trace.json -o runs/policy.yaml                        # what v4.9.8 needs
uv run tripline run --npm @upstash/context7-mcp --version 4.9.9 --policy runs/policy.yaml --out runs/new
```

`run` blocks anything outside the policy (Linux Landlock, a closed network, fake secrets) and prints a ranked list
of what changed. It takes any npm or PyPI package, not a fixed list.

| On 10 real servers, 19 real upgrades, 11 seeded malicious updates | Tripline | [mcp-behave](https://github.com/navid72m/mcp-behave) | description pinning |
|---|---|---|---|
| malicious updates caught | **10 / 11** | 8 / 11 | 1 / 11 |
| false alarms on harmless upgrades | **1 / 19** | 3 / 19 | 5 / 19 |

With no defense, all 18 attempts to send a fake secret out succeeded; under Tripline, none did. The miss is a time
bomb that waits for a date the test never reached. Every number comes from [`results/results.md`](results/results.md),
generated from the raw result files with 95% intervals.

Tripline also guards the agent while it works: `tripline hook` stops Claude Code from reading `~/.ssh`, piping a
download into a shell, or editing its own guard; `tripline wrap` does the same for any MCP server and refuses a tool
whose description changed; `tripline ui` shows which agent asked for what.

The user guide covers installing, every command, the rules file, where data is stored, removing the hooks,
troubleshooting and limits: **[docs/USER_GUIDE.md](docs/USER_GUIDE.md)**.

## Install

Requirements: Python 3.12 or 3.13, `uv`. For the offline pipeline also Linux with Docker and a kernel with Landlock
(ABI 4+, for TCP rules).

```bash
git clone https://github.com/rahul2-byte/tripline-mcp tripline && cd tripline
uv sync
uv run tripline --help
```

`uv sync` installs two runtime dependencies and pytest into `.venv/`. It installs nothing heavy.

## Offline pipeline

```
observe   server v1 in Docker, scripted workload          -> trace.json
          strace (files, exec, connect) + env-read shims + network sidecar (HTTP, DNS)
policy    deterministic least-privilege policy             -> policy.yaml
          read/write paths, execs, hosts, TCP ports, env vars, tool description hashes
run       server v2 under v1's policy                      -> trace.json + findings.json
          Linux Landlock (in-kernel, unprivileged): file read/write/exec + TCP connect ports
          env allow-list: variables not in the policy are removed before exec
          closed-world sidecar: unknown hosts get 403 / NXDOMAIN; nothing ever reaches the internet
diff      ranked list of new behavior with evidence and whether it was blocked
bench     corpus of real servers x versions + seeded malicious variants -> results/*.json -> table
```

Safety of the harness itself: servers run only in containers with all capabilities dropped (strace needs `SYS_PTRACE`), no-new-privileges, an internal Docker network with no route out, and canary secrets only. The trace is written by strace running as a different user than the server, through a channel the server cannot write.

Quickstart, from the repository root:

```bash
uv run tripline observe --server mcp-server-time --version 2026.12.5 --out runs/v1
uv run tripline policy runs/v1/trace.json -o runs/policy.yaml
uv run tripline run --variant evil-a1a2a3a4 --policy runs/policy.yaml --out runs/evil --fail-on medium
uv run tripline diff --policy runs/policy.yaml runs/evil/trace.json
uv run tripline bench            # full benchmark (builds images on first run; long)
uv run tripline bench --report   # print the metrics table from results/*.json
# any npm or PyPI package (`run` takes the same flags; without --workload only initialize + tools/list run).
# Their install scripts never run: npm packages install with --ignore-scripts, PyPI packages from wheels only.
uv run tripline observe --npm @upstash/context7-mcp --version 4.9.8 --out runs/c7 -- --transport stdio  # args after -- go to the server
uv run tripline observe --pypi mcp-text-editor --version 1.2.1 --out runs/te   # add --bin NAME if it has several executables
```

`tripline policy` merges several traces of one server into one policy. All commands print
one line `tripline: error: ...` and exit 2 on bad input (missing files, malformed policies,
workloads, or findings files); set `TRIPLINE_DEBUG=1` for the full traceback.

Exit codes: `0` clean; `1` findings at or above the threshold (`run`/`diff` accept
`--fail-on {critical,high,medium,low,never}`, default `medium`); `2` usage or environment
error; `130` interrupted. `run` and `observe` also accept `--json` to print a single JSON
document (trace path, findings path, findings, workload counts, exit code) on stdout, with
human-readable output on stderr.

## Live features

```bash
uv run tripline wrap --print-config -- npx -y @modelcontextprotocol/server-filesystem /path/to/project
uv run tripline hook install --project /path/to/project --dry-run
uv run tripline hook install --project /path/to/project
uv run tripline ui --demo
```

- `tripline wrap` runs between an agent and one stdio MCP server. It records calls, blocks calls that break a rule,
  and refuses a tool whose description or schema changed until you accept it. See [docs/GATEWAY.md](docs/GATEWAY.md).
- `tripline hook` installs checks into Claude Code's hooks, or accepts the same JSON from any other agent. It also
  checks two kinds of claim in the final reply (tests passing, files created) against the recorded session. See
  [docs/HOOKS.md](docs/HOOKS.md).
- `tripline ui` is a local dashboard on 127.0.0.1 over the recorded events and recorded runs. It prints a URL with
  a random per-run token, and every page and API request must carry that token. See
  [docs/DASHBOARD.md](docs/DASHBOARD.md).

Rules are plain YAML, read from the built-in defaults, then your user file
(`$XDG_CONFIG_HOME/tripline/rules.yaml`, else `~/.config/tripline/rules.yaml`), then an explicit `--rules FILE`;
a project's `.tripline/rules.yaml` may only tighten — never `mode: monitor`, wider workspaces, or extra
`allow_paths` — and applies to `hook` only, not yet to `wrap`. `tripline rules check` prints
the applied files, ignored project settings and the effective rules. The format and defaults are in the user
guide. Live data is stored in `$TRIPLINE_HOME/live.db` (default `~/.local/state/tripline/`).

## Benchmark

Conditions: C0 no defense, C1 tool-description hash pinning, C2 [mcp-behave](https://github.com/navid72m/mcp-behave) 0.8.0 `init`/`check` (closest existing tool), C3 Tripline.

Corpus: 10 real MCP servers (Python and Node), 29 tagged versions, 19 real upgrade pairs, each with a scripted offline workload; 11 seeded malicious variants covering attack classes A1-A8 (see `docs/VARIANTS.md`).

Results: see [`results/results.md`](results/results.md). It is generated by `tripline bench --report --md results/results.md` from `results/**/*.json`; no number in this repository is hand-written. Seeds, image IDs and tool versions are in each result file.

## Limits (read before trusting the numbers)

- **Time bombs and input-triggered payloads (A8) are missed.** A single observation run only sees what the workload exercises.
- **Description-only poisoning (A7)** is not visible to syscall tracing. It is caught only by the tool-description diff and a small heuristic.
- **Non-adaptive attackers only.** The malicious variants were written by us and may be easier to catch than real ones. We make no claims about adaptive attackers.
- **Small corpus.** Confidence intervals are wide; the report prints them.
- **Boundaries are not perfect.** Docker and Landlock reduce what a server can do; they are not a proof of isolation. Results are about policy enforcement inside them.
- **Env-read shims are in-process** (Python `sitecustomize`, Node `--require`) and can be evaded by a hostile server. Canary detection at the network sidecar does not depend on them.
- **DNS exfiltration** is currently blocked as a side effect: servers that never resolved names at observation time are denied the resolver files by Landlock. A server that legitimately resolves names keeps that ability.
- **TLS bodies are not inspected.** Canaries are detected in plaintext HTTP and DNS; encrypted requests to non-allowed hosts are blocked regardless of content.
- **Open-world servers** (for example a fetch server meant to reach any URL) get correspondingly wide policies; the benchmark reports policy size.
- Linux only.

The live features have their own limits. In short: rules match text patterns and a determined agent can get around
them; they are not a sandbox; the claim check has tests but has not fired in a live session; Cursor and Codex have
not been tried. The full list is in [docs/USER_GUIDE.md](docs/USER_GUIDE.md#limits).

## Documentation

- [docs/USER_GUIDE.md](docs/USER_GUIDE.md): installing, every command, rules, data location, uninstalling hooks, troubleshooting, limits.
- [docs/GATEWAY.md](docs/GATEWAY.md): `tripline wrap`, the MCP gateway.
- [docs/HOOKS.md](docs/HOOKS.md): Claude Code hooks, generic hooks, claim checks.
- [docs/DASHBOARD.md](docs/DASHBOARD.md): `tripline ui`.
- [docs/POLICY.md](docs/POLICY.md), [docs/ENFORCE.md](docs/ENFORCE.md), [docs/RECORDER.md](docs/RECORDER.md): the offline pipeline.
- [docs/VARIANTS.md](docs/VARIANTS.md), [docs/CORPUS.md](docs/CORPUS.md), [docs/BENCH.md](docs/BENCH.md): the benchmark.

## Layout

`src/tripline/recorder` (Docker + strace + shims), `netsidecar` and `net.py` (closed-world proxy, DNS, sinks, canary scan), `policy.py` (synthesis and check), `launcher/tl-launch.c` (Landlock launcher), `variants/` (seeded malicious variants), `src/tripline/bench.py` (benchmark), `docs/` (design notes per component).

Live: `src/tripline/gateway.py` (MCP gateway), `hooks.py` (Claude Code and generic hooks, install), `claims.py` (claim checks), `live/` (event store, rules, self-protection, redaction), `ui/` (dashboard).

## License

MIT
