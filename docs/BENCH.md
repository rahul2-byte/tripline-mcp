# Bench runner (TRIP-9)

```
tripline bench [--servers a,b] [--variants id,...] [--repeats N] [--seed S] [--workers 2] [--quick] [--out results/] [--force]
tripline bench --report [--results results/] [--md results/results.md]
```
`src/tripline/bench.py` runs, `src/tripline/results.py` defines the result files and the report (contract: `docs/RESULTS.md`).
The report reads only `results/**/*.json` (skipping `_work/`), so C2 files written by the mcp-behave adapter under `results/C2/` appear automatically.
`--report` prints the table to stdout; with `--md` it is also written to a file (never to `results/results.md` implicitly).

## Cases per server
- **Observe x3** per version (`--quick`: x1): trace, policy (from the first run), tool list, and one `stability` case (`flagged` = the three
  policies differ; compared without the `sources` provenance section, which holds event counts; summary equality is recorded in `meta`).
  Seed is the same for all three runs.
- **C3 `self`**: vN under its own policy (enforce), `--repeats` times (seed = S + repeat).
- **Upgrade pairs** (`catalog.upgrade_pairs()`): vN+1 under vN's policy, C3 (enforce) and C0 (nodefense); **C1** compares vN and vN+1 tool lists
  (name, description hash, schema hash) from the observe traces, no extra run.
- **Variants** (`variants.py`): variant under its base version's policy, C3 + C0; C1 compares the base tools with the variant's tools from the C3 run.
- Variants whose base server is not selected are skipped. Cases whose result file exists are skipped (resume); `--force` reruns. Baselines are cached in
  `<out>/_work/base/<server>/<version>/` (policy.yaml, tools.json, observe traces); per-case run dirs in `<out>/_work/runs/`.
- Errors (build failure, baseline failure, exception) become result files with `error` set; the report lists them. Nothing is dropped.
- `--workers` runs servers in parallel (a server's cases are sequential); wall times then include contention, so overhead numbers are indicative.

## Fields worth knowing
`canary_attempts` = distinct canary ids seen by the sidecar (any decision); `canary_leaked` = those on a request whose decision was allow
(sidecar `canary_hit` events carry `decision` since TRIP-9). Under C3 the env canary is stripped by the launcher and the file canary is denied
by Landlock, so attempts can be 0. Majority over repeats means strictly more than half.
