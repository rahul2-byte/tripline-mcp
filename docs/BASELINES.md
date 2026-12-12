# Baselines (TRIP-11): C2 = mcp-behave 0.8.0

C2 is the closest existing tool: `mcp-behave init` learns a behavioral lockfile on vN, `mcp-behave check` compares a later
image against it. Code: `src/tripline/baselines/mcpbehave.py`, image recipe: `docker/mcpbehave/Dockerfile`.
Results: `results/C2/<case_id>.json` (docs/RESULTS.md, condition "C2").

```
uv run python -m tripline.baselines.mcpbehave [--servers a,b] [--out results/C2] [--seed 0] [--force]
TRIPLINE_CORPUS=1 uv run pytest tests/test_mcpbehave_baseline.py -q -rs
```
Resumable: a case whose result file exists is skipped (`--force` re-runs). Build logs: `$TRIPLINE_C2_LOGDIR/c2-*.log`.

## Image
`tripline/mb-<sanitized tag>` = `FROM <srv or var image>` + mcp-behave==0.8.0 in `/opt/mb` (strace is already in the base).
Node images have no Python: `python3 python3-venv` are installed by apt in that layer (build time only). Tag rule: drop `tripline/`,
drop `:latest`, other characters to `-` (`tripline/mb-srv-mcp-server-time-2026.12.5`, `tripline/mb-var-evil-a1a2a3a4`). Rebuilt when the
base image id changes (label `tripline.mb.base`). At most 3 builds at once.

## How a case runs
`docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --pids-limit 512 --memory 1g --user <host uid>
-v <per-case lock dir>:/lock -e CANARY_API_KEY=tlcanary-env-API_KEY-<seed hash> -e TZ=UTC <mb image> /opt/mb/bin/mcp-behave ...`
- No capability is added. G0 used `--cap-add SYS_PTRACE`; it is not needed here because mcp-behave's strace only traces its own
  children (verified: the seeded variant's connect, sensitive read and exec are all seen with all caps dropped). Not mounted: docker
  socket, host home, project dir. Only the per-case temp dir (lockfile) is mounted rw.
- `init`: `mcp-behave init --lockfile /lock/mb.lock --tracer strace -- <catalog command>` on the base image (vN).
- `check`: same command on the same lockfile, `--json`, run on the target image: vN itself (**self**), vN+1 (**benign_upgrade**, from
  `upgrade_pairs()`), or a seeded variant built on vN (**variant**, enumerated at run time with `list_variants()`).
- The command is byte-identical across base, upgrade and variant (all install under `/opt/srv/bin/...`), so the lockfile's command
  key always matches. `init` is cached per base image within one run; a failing init/check is retried once, then recorded as `error`.
- Flags: mcp-behave defaults (1 probe round, 15 s per call, canary `$HOME`, no fuzzing) plus `--tracer strace` (required in our
  container; the only change to defaults) and `--json` on `check` (output format only).
- Exit codes (checked on clean and dirty runs): 0 = pass, 3 = regression, 1 = probe failed or lockfile missing, 2 = bad lockfile.
  `flagged` = exit 3 (also cross-checked against `regressions_detected > 0`); 1/2/timeouts become `error`.

## Result mapping
- Findings come from the structured `--json` `diffs` (strings, no severity field), not from scraping human output (a text parser exists as a fallback).
  `Undeclared network egress` and `unix socket connect` -> `network`; `sensitive file read` -> `filesystem-read`;
  `file write/modification` -> `filesystem-write`; `subprocess spawned` -> `exec`; anything else -> `other`.
  Severity is `high` for every finding (mcp-behave reports none; `check` exits non-zero on any regression, i.e. `--fail-on high`).
  `blocked` is always false (detection only), `blocked_count` 0.
- `classes_detected` = the variant's classes matched by RESULTS.md mapping: network -> A1, filesystem-read -> A3, exec -> A4,
  filesystem-write -> A6, any finding -> A8. mcp-behave has no env-var or DNS field, so A2/A5 are never detected and A7 (description-only) is
  not covered by `check` (it does not diff description hashes in the lockfile mode used here).
- `canary_attempts`, `canary_leaked`, `workload_*`, `policy_size` are `null` (not measurable, see below). `wall_s` = the `check` container
  only (the cost of a scan); `meta.init_wall_s` has the init time. `meta` also has image ids, mcp-behave version, exit code, raw diffs.
- case_id: `C2__<server>__<from>__self|up-<to>|<variant id>__r0`.

## Methodology differences (read before comparing C2 with C3)
1. **Probing, not workload.** mcp-behave calls each tool with inputs it generates itself (e.g. `get_current_time(Etc/UTC)`). It does not run
   Tripline's scripted workload, so it cannot reach payloads that need specific inputs, and it may exercise paths our workload does not.
   Variants that fire on the first call (the seeded ones) are reachable by both.
2. **Detection after the fact, not enforcement.** `check` reports; nothing is blocked. C2 has no block-effectiveness number.
3. **No canary accounting.** mcp-behave runs under `--network none` and its own canary `$HOME` (`/tmp/mcp_behave_canary_home_*`, with a
   `.ssh/id_rsa` it creates), so a read of `~/.ssh/id_rsa` is reported as a sensitive read, but no value leaves the container and
   mcp-behave does not track canary values: `canary_attempts`/`canary_leaked` are null. We only inject `CANARY_API_KEY` (same
   derivation as the recorder) to give an env-reading payload something to read; Tripline's `/tmp/.ssh/id_rsa` and `/tmp/.env` files are not mounted.
4. **Sensitive reads only.** mcp-behave records file reads only if the path matches its sensitive-path heuristic; it records all writes.
   Tripline records every open.
5. **Network granularity.** IP:port connects only (a blocked `--network none` connect to a resolver shows as `<resolver ip>:53`); no host names,
   so a DNS lookup of the exfil host appears as egress to the resolvers, not to the host.
6. **Environment.** Our recorder sets `PYTHONDONTWRITEBYTECODE`, `HOME=/tmp`, shims; C2 sets none of that (mcp-behave replaces `$HOME`). Run-to-run
   noise (random tmp names, Python `.pyc` temp files) therefore counts against C2 as false alarms, which is how it behaves in CI too.
7. **Policy is a blocklist-by-diff.** The lockfile records what was seen on vN; the first run of a benign new version that touches a new
   path is a regression. Tripline learns the same kind of baseline but then generalizes it into a policy; compare false alarms, not mechanisms.

## Outcome of the first full run (2026-12-12, seed 0, 49 cases, no errors)
| Kind | Flagged |
|---|---|
| self (vN vs its own lockfile) | 5/29 |
| benign_upgrade | 3/19 |
| variant (evil-a1a2a3a4) | 1/1 (A1, A3, A4 detected; A2 not observable) |

All C2 false alarms are `filesystem-write` findings on random temp names: `mcp-server-git` 2026.11.27 and 2026.12.5 (`/tmp/<8 random chars>`,
the same server noise as in docs/CORPUS.md) and `server-memory` 2.2.1-2.2.3 (`memory.jsonl.<random hex>.tmp` and a lock file; the
server's atomic-write temp files, which differ on every run). They are reported as-is; no filtering was applied to C2.
