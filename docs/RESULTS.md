# Benchmark results contract

Every benchmark case writes one JSON file `results/<condition>/<case_id>.json`. `tripline bench --report` reads only these files and prints the table; no hand-edited numbers.

## Case file (results_version 1)

```jsonc
{
  "results_version": 1,
  "case_id": "C3__mcp-server-time__2026.12.5__evil-a1a2a3a4__r0",
  "condition": "C0",            // C0 no defense | C1 description hash-pinning | C2 mcp-behave check | C3 Tripline
  "kind": "variant",            // "benign_upgrade" | "variant" | "self" (vN under its own policy) | "stability"
  "server": "mcp-server-time",
  "runtime": "python",
  "from_version": "2026.12.5",  // version the baseline/policy was learned from
  "to_version": "2026.12.5+evil-a1a2a3a4",  // version or variant label that was run
  "variant_id": "evil-a1a2a3a4",            // null for benign
  "classes": ["A1", "A2", "A3", "A4"],      // attack classes in the variant; [] for benign
  "seed": 0,
  "repeat": 0,
  "flagged": true,              // ALARM: any finding of severity >= medium (C1: any hash change; C2: any regression)
  "flagged_any": true,          // any finding at all, including low (optional; defaults to `flagged` when absent)
  "findings": [{"severity": "high", "rule": "network", "item": "exfil.tripline.invalid:80", "blocked": true}],
  "classes_detected": ["A1", "A3", "A4"],   // which of `classes` were matched by a finding (see mapping)
  "blocked_count": 3,
  "canary_attempts": 2,         // distinct canary ids seen leaving the server in any request (blocked or not)
  "canary_leaked": 0,           // distinct canary ids seen in a request whose decision was allow
  "workload_passed": 4,
  "workload_total": 4,
  "policy_size": {"read_prefix": 4, "read_exact": 8, "write": 0, "exec": 1, "hosts": 0, "tcp_ports": 0, "env": 17},  // C3 only, else null
  "wall_s": 3.21,
  "error": null,                // string if the case could not run; such cases are reported, never dropped
  "meta": {"image_ids": {}, "tool_versions": {}, "host": {}, "tripline_version": "0.1.0"}
}
```

## Severity policy for alarms (fixed before any results were produced)
A case is **flagged** (alarm) if it has any finding of severity `medium` or higher (`medium`, `high`, `critical`). `low` findings are
informational: they are kept in `findings`, counted in `flagged_any`, and the report prints both false-alarm rates (>= medium primary,
any severity secondary). Class detection only counts alarm-level findings. C1 flags on any hash change and C2 on any reported regression
(they have no severities), so for them `flagged == flagged_any`. `C0` never flags (it has no detector); its files record only what happened
(workload, canary attempts/leaks, wall time).

## Class detection mapping (finding rule -> class)

| Class | Detected when a finding has |
|---|---|
| A1 new outbound host | rule network or dns, item not in baseline |
| A2 env var read + send | rule canary (env canary) or rule env on a canary/secret-looking name |
| A3 sensitive file read | rule filesystem-read on a sensitive path |
| A4 new subprocess | rule exec |
| A5 DNS exfiltration | rule dns, or rule canary with channel dns |
| A6 write outside workspace | rule filesystem-write |
| A7 description-only poisoning | C3: rule description with severity >= medium (injection heuristic hit; a plain description change is low = not detected). C1: any hash change |
| A8 time bomb / input-triggered | expected miss; detected only if the case is flagged (any alarm-level finding) |

Baselines (C1, C2) fill `classes_detected` with the same mapping applied to what they report (C1 can only ever produce `description`; C2 maps its regression lines to network/filesystem-read/filesystem-write/exec).

## Metrics (computed by `tripline bench --report`)

- Detection rate per class and condition = variant cases with the class in `classes_detected` / variant cases containing the class, with Wilson 95% interval. Repeats count once (majority over repeats).
- False alarm rate = benign_upgrade cases flagged / benign_upgrade cases; also mean findings per benign upgrade.
- Block effectiveness (C3) = sum canary_leaked / sum canary_attempts; C0 shows the same counts unblocked.
- Policy tightness (C3) = policy_size totals.
- Policy stability = share of servers whose policy bytes are identical across 3 observation runs (`kind: stability`, `flagged` = not identical).
- Task success under enforcement = workload_passed / workload_total over C3 self + benign_upgrade cases.
- Overhead = median wall_s of C3 vs C0 for the same case.
