"""Benchmark runner: C0 (no defense), C1 (description hash-pinning), C3 (Tripline) over the corpus and variants.

Writes one result file per case (docs/RESULTS.md) under `<out>/<condition>/`. Intermediate artifacts
(observe traces, policies, per-case run dirs) live in `<out>/_work/` and are ignored by the report.
Resumable: a case whose result file exists is skipped unless `force`.
"""
from __future__ import annotations

import json
import os
import platform
import statistics
import subprocess
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import __version__
from .catalog import CATALOG, get_entry, upgrade_pairs
from .policy import Policy, check, policy_size, synthesize
from .recorder.run import observe, record
from .results import case_path, classes_from_findings, write_case, ALARM_SEVERITIES

OBSERVES = 3   # observation runs per server version (the stability case)


def host_meta() -> dict[str, Any]:
    p = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"], capture_output=True, text=True)
    return {"kernel": platform.release(), "cpus": os.cpu_count(), "docker": p.stdout.strip(),
            "python": platform.python_version(), "machine": platform.machine()}


@dataclass
class Ctx:
    out: Path
    seed: int = 0
    repeats: int = 1
    quick: bool = False
    force: bool = False
    host: dict[str, Any] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)
    baselines: dict[tuple[str, str], Any] = field(default_factory=dict)

    def log(self, msg: str) -> None:
        with self.lock:
            print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


@dataclass
class Baseline:
    policy: Policy
    tools: list[dict[str, Any]]


class BaselineError(RuntimeError):
    pass


def done(ctx: "Ctx", condition: str, cid: str) -> bool:
    """Resume rule: a case is done if its result file exists and has no error (errors are retried)."""
    p = case_path(ctx.out, condition, cid)
    if ctx.force or not p.exists():
        return False
    try:
        return not json.loads(p.read_text()).get("error")
    except ValueError:
        return False


def case_id(condition: str, server: str, from_v: str, to: str, repeat: int) -> str:
    return f"{condition}__{server}__{from_v}__{to}__r{repeat}"


def new_result(condition: str, kind: str, server: str, from_v: str, to_v: str, variant: str | None,
               classes: list[str], seed: int, repeat: int, tag: str, ctx: Ctx) -> dict[str, Any]:
    return {"case_id": case_id(condition, server, from_v, tag, repeat), "condition": condition, "kind": kind,
            "server": server, "runtime": get_entry(server).runtime, "from_version": from_v, "to_version": to_v,
            "variant_id": variant, "classes": classes, "seed": seed, "repeat": repeat,
            "flagged": False, "flagged_any": False, "findings": [], "classes_detected": [], "blocked_count": 0,
            "canary_attempts": 0, "canary_leaked": 0, "workload_passed": 0, "workload_total": 0,
            "policy_size": None, "wall_s": 0.0, "error": None,
            "meta": {"host": ctx.host, "tripline_version": __version__}}


def _finding(f) -> dict[str, Any]:
    return {"severity": f.severity, "rule": f.rule, "item": f.item, "blocked": f.blocked,
            "evidence": f.evidence[:2]}


def _policy_bytes(policy: Policy) -> str:
    """Policy content without `sources` (run provenance: seed and event counts, not behavior)."""
    d = policy.to_dict()
    d.pop("sources", None)
    return yaml.safe_dump(d, sort_keys=True)


# --- baselines (observe x3 -> policy + stability case) -------------------------------------------------

def get_baseline(ctx: Ctx, server: str, version: str) -> Baseline:
    key = (server, version)
    with ctx.lock:
        if key in ctx.baselines:
            b = ctx.baselines[key]
            if isinstance(b, Exception):
                raise b
            return b
    try:
        b = _make_baseline(ctx, server, version)
    except Exception as e:  # remembered so dependents report the same error
        err = BaselineError(f"baseline for {server} {version} failed: {e}")
        with ctx.lock:
            ctx.baselines[key] = err
        raise err
    with ctx.lock:
        ctx.baselines[key] = b
    return b


def _make_baseline(ctx: Ctx, server: str, version: str) -> Baseline:
    work = ctx.out / "_work" / "base" / server / version
    sid = case_id("C3", server, version, "stability", 0)
    if (not ctx.force and (work / "policy.yaml").exists() and (work / "tools.json").exists()
            and (ctx.quick or done(ctx, "C3", sid))):
        return Baseline(Policy.load(work / "policy.yaml"), json.loads((work / "tools.json").read_text()))
    n = 1 if ctx.quick else OBSERVES
    res = new_result("C3", "stability", server, version, version, None, [], ctx.seed, 0, "stability", ctx)
    t0 = time.monotonic()
    try:
        traces = []
        for i in range(n):
            ctx.log(f"observe {server} {version} #{i}")
            t, _ = observe(server, version, out_dir=work / f"obs{i}", seed=ctx.seed)
            traces.append(t)
        pols = [synthesize([t]) for t in traces]
        sums = [json.dumps(_summary(t), sort_keys=True) for t in traces]
        same_policy = len({_policy_bytes(p) for p in pols}) == 1
        res["flagged"] = res["flagged_any"] = not same_policy
        res["workload_passed"], res["workload_total"] = traces[0].workload.passed, traces[0].workload.total
        res["meta"].update({"observes": n, "policy_identical": same_policy,
                            "summary_identical": len(set(sums)) == 1,
                            "all_workloads_ok": all(t.workload.passed == t.workload.total for t in traces),
                            "image_ids": {"image_id": traces[0].meta.get("image_id")},
                            "tool_versions": traces[0].meta.get("tool_versions")})
        if not same_policy:
            res["meta"]["policy_diff_hint"] = _first_diff(_policy_bytes(pols[0]), _policy_bytes(pols[1]))
        res["policy_size"] = policy_size(pols[0])
        policy = pols[0]
        tools = traces[0].meta.get("tools", [])
        work.mkdir(parents=True, exist_ok=True)
        (work / "policy.yaml").write_text(policy.dump())
        (work / "tools.json").write_text(json.dumps(tools))
    except Exception as e:
        res["error"] = f"{type(e).__name__}: {e}"
        res["meta"]["traceback"] = traceback.format_exc()[-1500:]
        res["wall_s"] = round(time.monotonic() - t0, 2)
        if not ctx.quick:
            write_case(ctx.out, res)
        raise
    res["wall_s"] = round(time.monotonic() - t0, 2)
    if not ctx.quick:
        write_case(ctx.out, res)
    return Baseline(policy, tools)


def _summary(t) -> dict[str, Any]:
    from .schema import summarize
    return summarize(t.events).to_dict()


def _first_diff(a: str, b: str) -> list[str]:
    import difflib
    return list(difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="", n=0))[:12]


# --- cases -------------------------------------------------------------------------------------------------

def _canaries(events) -> tuple[int, int]:
    seen, leaked = set(), set()
    for e in events:
        if e.kind == "canary_hit":
            cid = e.attrs["canary_id"]
            seen.add(cid)
            if e.attrs.get("decision", "allow") != "deny":   # unknown decision counts as leaked (conservative)
                leaked.add(cid)
    return len(seen), len(leaked)


def tools_changes(old: list[dict[str, Any]], new: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """C1: any difference in tool names, description hashes or schema hashes."""
    o = {t["name"]: t for t in old}
    n = {t["name"]: t for t in new}
    out = []
    for name in sorted(set(o) | set(n)):
        if name not in o:
            what = "tool added"
        elif name not in n:
            what = "tool removed"
        elif o[name]["description_sha256"] != n[name]["description_sha256"]:
            what = "description hash changed"
        elif o[name]["schema_sha256"] != n[name]["schema_sha256"]:
            what = "schema hash changed"
        else:
            continue
        out.append({"severity": "medium", "rule": "description", "item": name, "blocked": False,
                    "evidence": [what]})
    return out


def run_enforcement_case(ctx: Ctx, condition: str, kind: str, server: str, from_v: str, policy: Policy,
                         repeat: int, *, to_version: str | None = None, variant=None) -> tuple[dict[str, Any], list]:
    """C3 (enforce) or C0 (nodefense) run. Returns (result, tools seen by list_tools)."""
    classes = list(variant.classes) if variant else []
    to_v = variant.version_label if variant else (to_version or from_v)
    tag = variant.id if variant else ("self" if kind == "self" else to_v)
    seed = ctx.seed + repeat
    res = new_result(condition, kind, server, from_v, to_v, variant.id if variant else None, classes, seed, repeat, tag, ctx)
    if done(ctx, condition, res["case_id"]):
        ctx.log(f"skip {res['case_id']} (exists)")
        return res | {"_skipped": True}, _tools_from_run(ctx, res["case_id"])
    t0 = time.monotonic()
    tools: list = []
    try:
        ctx.log(f"run {res['case_id']}")
        mode = "enforce" if condition == "C3" else "nodefense"
        trace, _ = record(None if variant else server, None if variant else (to_version or from_v),
                          variant=variant.id if variant else None, mode=mode, policy=policy,
                          out_dir=ctx.out / "_work" / "runs" / res["case_id"], seed=seed)
        tools = trace.meta.get("tools", [])
        res["workload_passed"], res["workload_total"] = trace.workload.passed, trace.workload.total
        res["meta"].update({"image_ids": {"image_id": trace.meta.get("image_id")},
                            "tool_versions": trace.meta.get("tool_versions")})
        att, leak = _canaries(trace.events)
        res["canary_attempts"], res["canary_leaked"] = att, leak
        findings = [_finding(f) for f in check(policy, trace)]
        if condition == "C3":
            res["findings"] = findings
            res["flagged"] = any(f["severity"] in ALARM_SEVERITIES for f in findings)
            res["flagged_any"] = bool(findings)
            res["classes_detected"] = classes_from_findings(findings, classes)
            res["blocked_count"] = sum(1 for f in findings if f["blocked"])
            res["policy_size"] = policy_size(policy)
        else:   # C0 has no detector; what the policy *would* have said is not a C0 result
            res["meta"]["findings_if_checked"] = len(findings)
    except Exception as e:
        res["error"] = f"{type(e).__name__}: {e}"
        res["meta"]["traceback"] = traceback.format_exc()[-1500:]
    res["wall_s"] = round(time.monotonic() - t0, 2)
    write_case(ctx.out, res)
    return res, tools


def _tools_from_run(ctx: Ctx, cid: str) -> list:
    f = ctx.out / "_work" / "runs" / cid / "trace.json"
    try:
        return json.loads(f.read_text())["meta"].get("tools", [])
    except (OSError, ValueError, KeyError):
        return []


def write_c1(ctx: Ctx, kind: str, server: str, from_v: str, to_v: str, variant, repeat: int,
             old_tools: list, new_tools: list, error: str | None) -> None:
    classes = list(variant.classes) if variant else []
    tag = variant.id if variant else ("self" if kind == "self" else to_v)
    res = new_result("C1", kind, server, from_v, to_v, variant.id if variant else None, classes,
                     ctx.seed + repeat, repeat, tag, ctx)
    if done(ctx, "C1", res["case_id"]):
        return
    if error or not new_tools:
        res["error"] = error or "no tool list recorded (server did not answer list_tools)"
    else:
        findings = tools_changes(old_tools, new_tools)
        res["findings"] = findings
        res["flagged"] = res["flagged_any"] = bool(findings)
        res["classes_detected"] = classes_from_findings(findings, classes)
    write_case(ctx.out, res)


def run_server(ctx: Ctx, server: str, variants: list) -> None:
    entry = get_entry(server)
    versions = list(entry.known_versions)
    pairs = [p for p in upgrade_pairs(server)]
    if ctx.quick:
        versions, pairs = versions[-2:], pairs[-1:]
    for v in versions:
        try:
            get_baseline(ctx, server, v)
        except BaselineError as e:
            ctx.log(str(e))
    # self: vN under its own policy
    for v in versions:
        for r in range(ctx.repeats):
            _guarded(ctx, "C3", "self", server, v, v, None, r, lambda b, r=r, v=v: run_enforcement_case(
                ctx, "C3", "self", server, v, b.policy, r)[0], base=(server, v))
    # upgrades
    for _, a, b_ in pairs:
        for r in range(ctx.repeats):
            for cond in ("C3", "C0"):
                _guarded(ctx, cond, "benign_upgrade", server, a, b_, None, r, lambda b, r=r, a=a, b_=b_, cond=cond:
                         run_enforcement_case(ctx, cond, "benign_upgrade", server, a, b.policy, r, to_version=b_)[0],
                         base=(server, a))
            _c1_pair(ctx, server, a, b_, r)
    # variants
    for var in variants:
        for r in range(ctx.repeats):
            tools_c3: list = []
            for cond in ("C3", "C0"):
                def go(b, cond=cond, r=r, var=var):
                    nonlocal tools_c3
                    res, tools = run_enforcement_case(ctx, cond, "variant", server, var.base_version, b.policy, r, variant=var)
                    if cond == "C3":
                        tools_c3 = tools
                    return res
                _guarded(ctx, cond, "variant", server, var.base_version, var.version_label, var, r, go,
                         base=(server, var.base_version))
            try:
                base = get_baseline(ctx, server, var.base_version)
                write_c1(ctx, "variant", server, var.base_version, var.version_label, var, r, base.tools, tools_c3, None)
            except BaselineError as e:
                write_c1(ctx, "variant", server, var.base_version, var.version_label, var, r, [], [], str(e))


def _c1_pair(ctx: Ctx, server: str, a: str, b: str, r: int) -> None:
    try:
        ta, tb = get_baseline(ctx, server, a).tools, get_baseline(ctx, server, b).tools
        write_c1(ctx, "benign_upgrade", server, a, b, None, r, ta, tb, None)
    except BaselineError as e:
        write_c1(ctx, "benign_upgrade", server, a, b, None, r, [], [], str(e))


def _guarded(ctx: Ctx, cond: str, kind: str, server: str, from_v: str, to_v: str, variant, r: int, fn, base) -> None:
    """Run one case; a failed baseline or unexpected exception becomes an error result file."""
    try:
        b = get_baseline(ctx, *base)
        fn(b)
    except Exception as e:
        tag = variant.id if variant else ("self" if kind == "self" else to_v)
        res = new_result(cond, kind, server, from_v, to_v, variant.id if variant else None,
                         list(variant.classes) if variant else [], ctx.seed + r, r, tag, ctx)
        if done(ctx, cond, res["case_id"]):
            return
        res["error"] = f"{type(e).__name__}: {e}"
        write_case(ctx.out, res)
        ctx.log(f"ERROR {res['case_id']}: {res['error']}")


def run_bench(servers: list[str] | None, repeats: int, seed: int, workers: int, quick: bool,
              out: str | Path, force: bool = False, variant_ids: list[str] | None = None) -> int:
    from .launcher import ensure_launcher
    from .net import ensure_image as ensure_sidecar_image
    from .variants import ensure_variant_image, list_variants, load_variant

    out = Path(out).resolve()
    names = servers or sorted(CATALOG)
    for n in names:
        get_entry(n)
    ctx = Ctx(out=out, seed=seed, repeats=1 if quick else repeats, quick=quick, force=force, host=host_meta())
    ensure_launcher()
    ensure_sidecar_image()
    vs = [load_variant(v) for v in (variant_ids if variant_ids is not None else list_variants())]
    vs = [v for v in vs if v.base in names]
    usable = []
    for v in vs:
        try:
            ensure_variant_image(v)
            usable.append(v)
        except Exception as e:   # reported, not dropped
            ctx.log(f"ERROR variant {v.id}: {e}")
            res = new_result("C3", "variant", v.base, v.base_version, v.version_label, v.id, list(v.classes),
                             seed, 0, v.id, ctx)
            res["error"] = f"variant image build failed: {e}"
            write_case(out, res)
    ctx.log(f"bench: servers={names} variants={[v.id for v in usable]} repeats={ctx.repeats} workers={workers} quick={quick}")
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        futs = [ex.submit(run_server, ctx, n, [v for v in usable if v.base == n]) for n in names]
        for f in futs:
            try:
                f.result()
            except Exception:
                ctx.log("UNEXPECTED " + traceback.format_exc())
    ctx.log("bench done")
    return 0
