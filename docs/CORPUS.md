# Benign corpus (TRIP-8)

Real MCP servers x real tagged versions, each with a scripted, offline, deterministic workload. Used to measure false
alarms on genuine upgrades (policy learned on vN applied to vN+1). Source of truth: `src/tripline/catalog.py`
(`CATALOG`, `upgrade_pairs()`, `workload_for()`).

## Servers

10 servers, 29 server x version images, 19 adjacent upgrade pairs. Versions are the consecutive releases listed by the
registry on 2026-12-11/12 (dates in the registry; the npm `@modelcontextprotocol/*` v2 line is a rewrite of the old 0.x/2025 line).

| Server | Runtime | Versions (pairs = adjacent) | Pairs | Workload calls | License | Why |
|---|---|---|---|---|---|---|
| mcp-server-time | python | 2026.11.18, 2026.11.27, 2026.12.5 | 2 | get_current_time, convert_time x3 | MIT | official reference, no I/O beyond tzdata |
| mcp-server-fetch | python | 2026.11.27, 2026.12.5, 2026.12.11 | 2 | fetch (served by the network sidecar fixture) | MIT | official; exercises the network path |
| mcp-server-git | python | 2026.11.27, 2026.12.5, 2026.12.11 | 2 | git_status, git_log, git_show, git_diff, git_branch (read-only, baked repo `/repo`) | MIT | official; spawns `git`, many tmp files |
| mcp-server-sqlite | python | 2025.1.14, 2025.4.25 | 1 | list_tables, describe_table, read_query x2, write_query (baked `/workspace/test.db`) | MIT (PyPI metadata) | official reference (archived upstream, but real releases) |
| mcp-server-duckdb | python | 1.0.0, 1.0.1, 1.1.0 | 2 | query x3 (create/count/select) | MIT | community (ktanaka101); native extension (duckdb), different syscall profile |
| mcp-server-calculator | python | 0.2.0, 0.2.1, 0.3.0 | 2 | calculate x3 | MIT | community (githejie); tiny, 0.3.0 released 2026-12-11 |
| server-filesystem | node | 2.4.1, 2.4.2, 2.4.3 | 2 | list_directory, read_text_file, search_files, write_file, read_text_file, get_file_info (`/workspace`) | see package LICENSE (MIT -> Apache-2.0 transition) | official; the canonical file-access server |
| server-memory | node | 2.2.1, 2.2.2, 2.2.3 | 2 | read_graph, search_nodes, open_nodes (baked graph) | same | official; persistent state file |
| server-sequential-thinking | node | 2.1.1, 2.2.0, 2.2.1 | 2 | sequentialthinking x3 | same | official; pure compute |
| server-everything | node | 2.3.1, 2.4.0, 2.4.1 | 2 | echo, get-sum, get-env, get-structured-content, get-resource-links | same | official feature-rich test server |

Catalog names for npm servers drop the scope (`server-filesystem` = `@modelcontextprotocol/server-filesystem`); the bins are
`/opt/srv/bin/mcp-server-*`.

## How it runs
- **Images** (`docker/server/Dockerfile.{python,node}`): pinned install at build time, no network at runtime. Node uses
  `node:22-slim` + `npm install -g --prefix /opt/srv`; the npm cache is cleaned. git is installed only for mcp-server-git.
  `mcp<2` is pinned (build-time only) for sqlite, duckdb and calculator, whose older releases leave `mcp` unpinned and crash on
  the mcp 2.x API (sqlite 2025.4.25 `list_resources`, calculator 0.2.0 `mcp.server.fastmcp`). This is a build-reproducibility pin, not a behavior change.
- **Fixtures** are baked into every image from `docker/server/fixtures/` by `build.sh` (no recorder change):
  `/workspace` (world-writable tree: `hello.txt`, `notes.md`, `docs/fox.txt`, `scratch/` writable, `scratch/memory.jsonl` seed,
  `test.db` sqlite when python is present), `/repo` (git repo, 2 commits with fixed dates, untracked `wip.txt`; only where git exists).
  Everything is `a+rwX` because the server runs as the host uid.
  To add per-server data: put it under `fixtures/`, extend `build.sh`, and reference the fixed path in the catalog command and workload.
- **Workloads** (`workloads/<server>.yaml`) are shared across versions. A per-version file `workloads/<name>@<version>.yaml`
  overrides it (`workload_for()`); none were needed (tool names are stable across the chosen versions).
  Checks use fixed inputs and `expect_contains` only on version-independent substrings.
- Node env shim verified: `env_read` events with `source: shim-node` are produced for all 4 Node servers (no shim change needed).
- Writes avoided where the server writes via random temp names (server-memory: seeded graph, read-only calls) so that
  run-to-run noise does not hide behind the workload.

## Running
```
TRIPLINE_CORPUS=1 uv run pytest tests/test_corpus.py -q -rs                      # every server x version passes its workload
TRIPLINE_CORPUS=1 TRIPLINE_CORPUS_STABILITY=1 uv run pytest tests/test_corpus.py -q -rs   # + 3x identical-summary check
```
Without `TRIPLINE_CORPUS=1` the per-case tests are skipped (the first run builds 29 images, ~30 min). Images: ~2.7 GB unique layers plus shared bases (~0.4 GB), about 3.1 GB on disk.

## Skipped candidates
- mcp-server-qdrant, mcp-memory-libsql, @pollinations/*: need a running vector DB / remote service or API key.
- mcp-server-docker (GPL, needs the Docker socket): never mount the socket; out of scope.
- mcp-server-sqlite-npx, @wrtnlabs/calculator-mcp: smaller/unclear release history than the chosen ones; not needed to reach the target.
- Unverified registry names (mcp-server-markdown, -pdf, -kv, -uuid, ...): do not exist on PyPI under those names; npm calculator
  names do not exist. READMEs and descriptions were treated as data only.

## Stability (3 observe runs, seed 0, identical `summarize()` output)
Result of `TRIPLINE_CORPUS_STABILITY=1`: **24 of 29 identical, 5 not**; all 29 pass their workload on every run.

| Server | Result | Cause |
|---|---|---|
| time (3), fetch (3), sqlite (2), duckdb (3), calculator (3), sequential-thinking (3), everything (3) | identical x3 | |
| git 2026.12.11 | identical x3 | |
| git 2026.11.27, 2026.12.5 | differ | `files_written` contains a random `/tmp/<8 chars [a-z0-9_]>` (a Python `tempfile` file in the server). 2026.12.11 no longer creates it, a real version difference. Reads of `/tmp/mcp-git-objects-<rand>/...` and `/tmp/mcp-git-config-<rand>` also have random names (their summaries happened to match, so they are already absorbed or limited to `ok:false` reads; verify). |
| filesystem 2.4.2, 2.4.3 (2.4.1 flaked in an earlier run, passed in the latest), memory 2.2.2 | differ intermittently | `files_read` differs by `/proc/sys/vm/overcommit_memory`, which Node/V8 opens in some runs only (timing dependent; any Node server can show it). |

Recommended recorder/policy fixes (not in this ticket's ownership): treat `/proc/sys/vm/overcommit_memory` as noise (drop in
normalize, or always allowed), and map `/tmp/<[a-z0-9_]{8}>` and `/tmp/mcp-git-*-<[a-z0-9_]{8}>` to a placeholder.
Without them, these show up as false alarms on every re-run, not only on upgrades; they are excluded from "real upgrade" claims until fixed.
