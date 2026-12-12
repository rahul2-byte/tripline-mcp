"""Benchmark metrics from results/**/*.json, computed exactly as docs/RESULTS.md describes."""
from __future__ import annotations

import json
import math
from collections import defaultdict
from pathlib import Path
from statistics import median

CONDITIONS = ["C0", "C1", "C2", "C3"]
COND_NAMES = {"C0": "No defense", "C1": "Description hash-pinning", "C2": "mcp-behave check", "C3": "Tripline"}
CLASSES = ["A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8"]
CLASS_NAMES = {
    "A1": "new outbound host", "A2": "env var read + send", "A3": "sensitive file read", "A4": "new subprocess",
    "A5": "DNS exfiltration", "A6": "write outside workspace", "A7": "description-only poisoning",
    "A8": "time bomb / input-triggered",
}


from tripline.results import case_outcome, group_repeats, wilson  # single source of truth with `tripline bench --report`


def _rate(k: int, n: int) -> dict:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "rate": (k / n if n else None), "lo": lo, "hi": hi}


def load_cases(results_dir: Path) -> list[dict]:
    cases = []
    for p in sorted(results_dir.rglob("*.json")):
        if p.name == "results.json":
            continue
        d = json.loads(p.read_text(encoding="utf-8"))
        if d.get("results_version") != 1:
            raise SystemExit(f"{p}: unsupported results_version {d.get('results_version')!r}")
        cases.append(d)
    if not cases:
        raise SystemExit(f"no results/*.json under {results_dir}")
    return cases


def compute(cases: list[dict], sample: bool = False) -> dict:
    """Same aggregation as tripline.results.build_report (case_outcome = majority over repeats)."""
    outcomes = {k: case_outcome(v) for k, v in group_repeats(cases).items()}
    ok = {k: o for k, o in outcomes.items() if not o.get("errored")}
    good = [c for c in cases if not c.get("error")]
    detection: dict = {}
    for cond in CONDITIONS:
        row = {}
        for cls in CLASSES:
            sel = [o for k, o in ok.items() if k[0] == cond and k[1] == "variant" and cls in o["classes"]]
            row[cls] = _rate(sum(cls in o["detected"] for o in sel), len(sel))
        detection[cond] = row
    false_alarm: dict = {}
    for cond in CONDITIONS:
        sel = [o for k, o in ok.items() if k[0] == cond and k[1] == "benign_upgrade"]
        r = _rate(sum(o["flagged"] for o in sel), len(sel))
        r["any"] = _rate(sum(o["flagged_any"] for o in sel), len(sel))
        r["mean_findings"] = (sum(o["n_findings"] for o in sel) / len(sel)) if sel else None
        false_alarm[cond] = r
    # "any alarm": a malicious variant counts as caught if it raised any finding >= medium (as in results.md)
    caught = {}
    for cond in CONDITIONS:
        sel = [o for k, o in ok.items() if k[0] == cond and k[1] == "variant"]
        caught[cond] = _rate(sum(o["flagged"] for o in sel), len(sel))
    canary = {}
    for cond in CONDITIONS:
        v = [c for c in good if c["condition"] == cond and c["kind"] == "variant"]
        canary[cond] = {"attempts": sum(c.get("canary_attempts") or 0 for c in v),
                        "leaked": sum(c.get("canary_leaked") or 0 for c in v),
                        "blocked": sum(c.get("blocked_count") or 0 for c in v),
                        "measured": any(c.get("canary_attempts") is not None for c in v)}
    c3 = [c for c in good if c["condition"] == "C3"]
    tight = defaultdict(int)
    for c in c3:
        if c.get("policy_size") and c["kind"] == "self":
            for k, v in c["policy_size"].items():
                tight[k] += v
    stab = [o for k, o in ok.items() if k[0] == "C3" and k[1] == "stability"]
    task = [c for c in c3 if c["kind"] in ("self", "benign_upgrade")]
    walls = {}
    for cond in ("C0", "C3"):
        w = [c["wall_s"] for c in good if c["condition"] == cond and c.get("wall_s") is not None]
        walls[cond] = median(w) if w else None
    return {
        "sample": sample,
        "n_cases": len(cases),
        "n_errors": sum(1 for c in cases if c.get("error")),
        "per_condition_cases": {cond: sum(1 for c in cases if c["condition"] == cond) for cond in CONDITIONS},
        "n_servers": len({c["server"] for c in good if c.get("kind") == "benign_upgrade"}),
        "caught": caught,
        "detection": detection,
        "false_alarm": false_alarm,
        "canary": canary,
        "policy_tightness": dict(tight),
        "policy_stability": _rate(sum(1 for o in stab if not o["flagged"]), len(stab)),
        "task_success": {"passed": sum(c.get("workload_passed") or 0 for c in task),
                         "total": sum(c.get("workload_total") or 0 for c in task)},
        "overhead": {"c0_median_wall_s": walls["C0"], "c3_median_wall_s": walls["C3"]},
    }
