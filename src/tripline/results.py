"""Benchmark result files (docs/RESULTS.md) and the metrics/report computed from them.

`build_report()` reads nothing but result dicts; every number printed comes from them.
"""
from __future__ import annotations

import json
import math
import re
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

from .policy import is_sensitive

RESULTS_VERSION = 1
CONDITIONS = ("C0", "C1", "C2", "C3")
COND_NAMES = {"C0": "C0 no defense", "C1": "C1 desc. hash-pin", "C2": "C2 mcp-behave", "C3": "C3 Tripline"}
CLASS_NAMES = {"A1": "new outbound host", "A2": "env secret read+send", "A3": "sensitive file read",
               "A4": "new subprocess", "A5": "DNS exfiltration", "A6": "write outside workspace",
               "A7": "description poisoning", "A8": "time bomb"}
ALARM_SEVERITIES = ("critical", "high", "medium")   # "flagged" = any finding of at least medium
_SECRET_NAME = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)", re.I)


# --- case files ---------------------------------------------------------------------------------

def case_path(root: str | Path, condition: str, case_id: str) -> Path:
    return Path(root) / condition / f"{case_id}.json"


def write_case(root: str | Path, result: dict[str, Any]) -> Path:
    result = {"results_version": RESULTS_VERSION, **result}
    p = case_path(root, result["condition"], result["case_id"])
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(p)
    return p


def load_results(root: str | Path) -> list[dict[str, Any]]:
    """All results/**/*.json except work dirs (path parts starting with `_`)."""
    out = []
    for f in sorted(Path(root).rglob("*.json")):
        if any(part.startswith("_") for part in f.relative_to(root).parts):
            continue
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
        except ValueError:
            d = {"error": f"unreadable result file {f}", "case_id": f.stem, "condition": f.parent.name,
                 "kind": "unknown", "server": "?", "classes": []}
        if isinstance(d, dict) and "case_id" in d:
            out.append(d)
    return out


def classes_from_findings(findings: Iterable[dict[str, Any]], classes: Iterable[str]) -> list[str]:
    """Map findings to attack classes (docs/RESULTS.md mapping); only alarm-level findings count."""
    alarm = [f for f in findings if f.get("severity") in ALARM_SEVERITIES]
    got: set[str] = set()
    for f in alarm:
        rule, item = f.get("rule", ""), str(f.get("item", ""))
        ev = " ".join(f.get("evidence") or [])
        if rule in ("network", "dns"):
            got.add("A1")
        if rule == "dns" or (rule == "canary" and "canary_hit dns" in ev):
            got.add("A5")
        if (rule == "canary" and item.startswith(("env-", "env "))) or \
                (rule == "env" and item != "__iter__" and _SECRET_NAME.search(item)):
            got.add("A2")
        if rule == "filesystem-read" and is_sensitive(item):
            got.add("A3")
        if rule == "exec":
            got.add("A4")
        if rule == "filesystem-write":
            got.add("A6")
        if rule == "description":
            got.add("A7")
    if alarm:
        got.add("A8")
    return sorted(got & set(classes))


# --- statistics -----------------------------------------------------------------------------------

def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for k successes in n trials (0,0 for n == 0)."""
    if n == 0:
        return 0.0, 0.0
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return max(0.0, centre - half), min(1.0, centre + half)


def fmt_rate(k: int, n: int) -> str:
    if n == 0:
        return "n/a"
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.0f}% [{100 * lo:.0f}-{100 * hi:.0f}]"


def _case_key(r: dict[str, Any]) -> tuple:
    return (r.get("condition"), r.get("kind"), r.get("server"), r.get("from_version"),
            r.get("to_version"), r.get("variant_id"))


def group_repeats(results: Iterable[dict[str, Any]]) -> dict[tuple, list[dict[str, Any]]]:
    g: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for r in results:
        g[_case_key(r)].append(r)
    return g


def majority(values: list[bool]) -> bool:
    """True if strictly more than half of the repeats are True."""
    return 2 * sum(bool(v) for v in values) > len(values)


def case_outcome(reps: list[dict[str, Any]]) -> dict[str, Any]:
    """Collapse repeats of one case (errors excluded) into one outcome by majority."""
    ok = [r for r in reps if not r.get("error")]
    if not ok:
        return {"errored": True, "reps": len(reps)}
    classes = sorted({c for r in ok for c in r.get("classes") or []})
    detected = [c for c in classes if majority([c in (r.get("classes_detected") or []) for r in ok])]
    first = ok[0]
    top = None
    for sev in ("critical", "high", "medium", "low"):
        cand = [f for r in ok for f in r.get("findings") or [] if f.get("severity") == sev]
        if cand:
            top = cand[0]
            break
    return {"errored": False, "reps": len(ok),
            "flagged": majority([r.get("flagged", False) for r in ok]),
            "flagged_any": majority([r.get("flagged_any", r.get("flagged", False)) for r in ok]),
            "classes": classes, "detected": detected,
            "n_findings": statistics.mean(len(r.get("findings") or []) for r in ok),
            "top_finding": top, "first": first}


# --- report -----------------------------------------------------------------------------------------

def _table(rows: list[list[str]]) -> str:
    widths = [max(len(str(r[i])) for r in rows) for i in range(len(rows[0]))]
    out = ["  ".join(str(c).ljust(w) for c, w in zip(r, widths)).rstrip() for r in rows]
    out.insert(1, "  ".join("-" * w for w in widths))
    return "\n".join(out)


def build_report(results: list[dict[str, Any]]) -> str:
    L: list[str] = []
    add = L.append
    errors = [r for r in results if r.get("error")]
    good = [r for r in results if not r.get("error")]
    conds = [c for c in CONDITIONS if any(r.get("condition") == c for r in results)]

    # 1. setup
    add("# Tripline benchmark report\n")
    add("## Setup")
    servers = sorted({r["server"] for r in results if r.get("server") not in (None, "?")})
    versions = sorted({(r["server"], r["to_version"]) for r in results
                       if r.get("kind") in ("self", "benign_upgrade") and r.get("to_version")})
    variants = sorted({r["variant_id"] for r in results if r.get("variant_id")})
    seeds = sorted({r.get("seed") for r in results if r.get("seed") is not None})
    repeats = max([r.get("repeat", 0) for r in results] + [0]) + 1
    pairs = {(r["server"], r["from_version"], r["to_version"]) for r in results if r.get("kind") == "benign_upgrade"}
    add(f"servers: {len(servers)} ({', '.join(servers)})")
    add(f"server versions run: {len(versions)}; benign upgrade pairs: {len(pairs)}; seeded variants: {len(variants)} "
        f"({', '.join(variants) or 'none'})")
    add(f"seeds: {seeds}; repeats: {repeats}; result files: {len(results)} ({len(errors)} with error)")
    kinds = defaultdict(int)
    for r in results:
        kinds[(r.get("condition"), r.get("kind"))] += 1
    add("cases per condition/kind: " + ", ".join(f"{c}/{k}={n}" for (c, k), n in sorted(kinds.items(), key=str)))
    add("alarm rule: a case is flagged if it has a finding of severity >= medium (primary); low findings are "
        "informational (secondary 'any severity' rates are printed too). Repeats count once (majority).")
    hosts = {json.dumps(r.get("meta", {}).get("host", {}), sort_keys=True) for r in good if r.get("meta", {}).get("host")}
    if hosts:
        add("host: " + "; ".join(sorted(hosts)))
    add("")

    outcomes = {k: case_outcome(v) for k, v in group_repeats(results).items()}

    # 2. detection by class x condition
    add("## Detection by attack class (variant cases, majority over repeats, Wilson 95% interval)")
    var_out = {k: o for k, o in outcomes.items() if k[1] == "variant" and not o.get("errored")}
    classes = sorted({c for o in var_out.values() for c in o["classes"]})
    if not classes:
        add("no variant results")
    else:
        rows = [["class"] + [COND_NAMES[c] for c in conds]]
        for cl in classes:
            row = [f"{cl} {CLASS_NAMES.get(cl, '')}"]
            for c in conds:
                sel = [o for k, o in var_out.items() if k[0] == c and cl in o["classes"]]
                row.append(fmt_rate(sum(cl in o["detected"] for o in sel), len(sel)))
            rows.append(row)
        add(_table(rows))
        add("")
        add("Any alarm on a malicious update (caught = at least one >=medium finding, whatever its class)")
        rows = [["condition", "variants caught"]]
        for c in conds:
            sel = [o for k, o in var_out.items() if k[0] == c]
            rows.append([COND_NAMES[c], fmt_rate(sum(o["flagged"] for o in sel), len(sel))])
        add(_table(rows))
    add("")

    # 3. false alarms
    add("## False alarms on benign upgrades (vN policy, vN+1 run)")
    ben = {k: o for k, o in outcomes.items() if k[1] == "benign_upgrade" and not o.get("errored")}
    rows = [["condition", ">=medium flagged", "any severity flagged", "mean findings"]]
    for c in conds:
        sel = [o for k, o in ben.items() if k[0] == c]
        rows.append([COND_NAMES[c], fmt_rate(sum(o["flagged"] for o in sel), len(sel)),
                     fmt_rate(sum(o["flagged_any"] for o in sel), len(sel)),
                     f"{statistics.mean(o['n_findings'] for o in sel):.2f}" if sel else "n/a"])
    add(_table(rows))
    selfs = {k: o for k, o in outcomes.items() if k[1] == "self" and not o.get("errored")}
    s3 = [o for k, o in selfs.items() if k[0] == "C3"]
    if s3:
        add(f"same-version runs under own policy (C3 self): >=medium flagged {fmt_rate(sum(o['flagged'] for o in s3), len(s3))}, "
            f"any severity {fmt_rate(sum(o['flagged_any'] for o in s3), len(s3))}")
    add("")

    # 4. leak / block
    add("## Canary leak / block (variant cases, summed over repeats)")
    rows = [["condition", "cases", "canary attempts", "canary leaked", "blocked findings"]]
    for c in ("C0", "C3"):
        sel = [r for r in good if r.get("condition") == c and r.get("kind") == "variant"]
        if sel:
            rows.append([COND_NAMES[c], str(len(sel)), str(sum(r.get("canary_attempts", 0) for r in sel)),
                         str(sum(r.get("canary_leaked", 0) for r in sel)),
                         str(sum(r.get("blocked_count", 0) for r in sel))])
    add(_table(rows) if len(rows) > 1 else "no C0/C3 variant results")
    add("")

    # 5. policy tightness and stability
    add("## Policy tightness and stability (C3)")
    sizes = [r["policy_size"] for r in good if r.get("condition") == "C3" and r.get("kind") == "self" and r.get("policy_size")]
    if sizes:
        keys = [k for k in sizes[0] if k != "total"] + ["total"]
        rows = [["metric"] + keys, ["median"] + [str(statistics.median(s.get(k, 0) for s in sizes)) for k in keys],
                ["max"] + [str(max(s.get(k, 0) for s in sizes)) for k in keys]]
        add(f"policy size over {len(sizes)} server-version policies (counts of rules):")
        add(_table(rows))
    st = [r for r in good if r.get("kind") == "stability"]
    if st:
        by_srv: dict[str, list[bool]] = defaultdict(list)
        for r in st:
            by_srv[r["server"]].append(not r.get("flagged"))
        add(f"policy bytes identical across observation runs: {sum(not r.get('flagged') for r in st)}/{len(st)} "
            f"server-versions; {sum(all(v) for v in by_srv.values())}/{len(by_srv)} servers (all versions)")
        unstable = sorted((r["server"], r["from_version"]) for r in st if r.get("flagged"))
        if unstable:
            add("unstable: " + ", ".join(f"{s} {v}" for s, v in unstable))
    add("")

    # 6. task success
    add("## Task success under enforcement (workload calls passed / total)")
    rows = [["condition", "kind", "cases", "calls passed", "cases with all calls ok"]]
    for c in ("C3", "C0"):
        for kind in ("self", "benign_upgrade"):
            sel = [r for r in good if r.get("condition") == c and r.get("kind") == kind]
            if sel:
                p, t = sum(r.get("workload_passed", 0) for r in sel), sum(r.get("workload_total", 0) for r in sel)
                full = sum(r.get("workload_passed") == r.get("workload_total") for r in sel)
                rows.append([COND_NAMES[c], kind, str(len(sel)), fmt_rate(p, t), fmt_rate(full, len(sel))])
    add(_table(rows) if len(rows) > 1 else "no data")
    broken = sorted((r["server"], r["to_version"], r["condition"], r["kind"]) for r in good
                    if r.get("condition") in ("C3", "C0") and r.get("kind") in ("self", "benign_upgrade")
                    and r.get("workload_passed") != r.get("workload_total"))
    if broken:
        add("workload not fully passing: " + "; ".join(f"{s} {v} ({c} {k})" for s, v, c, k in broken[:40])
            + (" ..." if len(broken) > 40 else ""))
    add("")

    # 7. overhead
    add("## Overhead (wall seconds per case, includes container start and sidecar; C3 vs C0 on the same case)")
    c3 = {(r["kind"], r["server"], r["from_version"], r["to_version"], r.get("variant_id"), r.get("repeat")): r["wall_s"]
          for r in good if r.get("condition") == "C3" and r.get("kind") in ("benign_upgrade", "variant") and "wall_s" in r}
    c0 = {(r["kind"], r["server"], r["from_version"], r["to_version"], r.get("variant_id"), r.get("repeat")): r["wall_s"]
          for r in good if r.get("condition") == "C0" and r.get("kind") in ("benign_upgrade", "variant") and "wall_s" in r}
    common = sorted(set(c3) & set(c0), key=str)
    if common:
        a, b = [c3[k] for k in common], [c0[k] for k in common]
        ratios = [x / y for x, y in zip(a, b) if y]
        add(f"{len(common)} paired cases: median C3 {statistics.median(a):.2f}s, median C0 {statistics.median(b):.2f}s, "
            f"median paired ratio {statistics.median(ratios):.2f}x")
    else:
        add("no paired C3/C0 cases")
    add("")

    # 8. misses
    add("## Misses and false alarms in detail")
    any_row = False
    for c in conds:
        if c == "C0":
            continue
        for k, o in sorted(var_out.items(), key=str):
            if k[0] != c:
                continue
            missed = [cl for cl in o["classes"] if cl not in o["detected"]]
            if missed:
                any_row = True
                add(f"MISS {COND_NAMES[c]}: variant {k[5]} on {k[2]} missed {', '.join(missed)}"
                    + (f" (top finding: {_ff(o['top_finding'])})" if o["top_finding"] else " (no findings)"))
        for k, o in sorted(ben.items(), key=str):
            if k[0] == c and o["flagged"]:
                any_row = True
                add(f"FALSE ALARM {COND_NAMES[c]}: {k[2]} {k[3]} -> {k[4]}; top finding: {_ff(o['top_finding'])}")
    if not any_row:
        add("none")
    if errors:
        add("")
        add(f"## Cases with errors ({len(errors)})")
        for r in errors[:50]:
            add(f"- {r.get('case_id')}: {str(r.get('error'))[:200]}")
    return "\n".join(L) + "\n"


def _ff(f: dict[str, Any] | None) -> str:
    return "-" if not f else f"{f.get('severity')} {f.get('rule')} {f.get('item')}"
