"""C2 baseline: mcp-behave 0.8.0 `init` + `check` (the closest existing tool), run in Docker.

For each target image (a catalog server image or a seeded variant image) a derived image
`tripline/mb-<sanitized tag>` adds mcp-behave in its own venv (/opt/mb). `init` learns a lockfile on vN,
`check` compares a later image against it. One result file per case under results/C2/ (docs/RESULTS.md).
See docs/BASELINES.md for the run rules and the methodology differences to Tripline.

    uv run python -m tripline.baselines.mcpbehave [--servers a,b] [--out results/C2] [--seed 0] [--force]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..catalog import CATALOG, get_entry, image_tag, upgrade_pairs

MB_VERSION = "0.8.0"
MB_DOCKERFILE_DIR = Path(__file__).resolve().parents[3] / "docker" / "mcpbehave"
DEFAULT_OUT = Path("results/C2")
LOG_DIR = Path(os.environ.get(
    "TRIPLINE_C2_LOGDIR", "/tmp/claude-1000/-home-zeek-Project-48/37176c0e-852f-4e97-b5c1-86f7871b55e8/scratchpad"))
RESULTS_VERSION = 1
TRACER = "strace"          # needed in our container (no LD_PRELOAD tracer for static/node), the only non-default flag
INIT_CHECK_TIMEOUT_S = 600
CONTAINER_LOCK = "/lock/mb.lock"
EXIT_PASS, EXIT_REGRESSION = 0, 3   # mcp-behave check: 0 pass, 1 probe/lockfile missing, 2 bad lockfile, 3 regression

# --- regression line parsing ------------------------------------------------------------------

_Q = r"'(?P<item>[^']*)'"
_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(rf"Undeclared network egress: {_Q}"), "network"),
    (re.compile(rf"Undeclared unix socket connect: {_Q}"), "network"),
    (re.compile(rf"Tool '[^']*' made undeclared network egress to {_Q}"), "network"),
    (re.compile(rf"Undeclared sensitive file read: {_Q}"), "filesystem-read"),
    (re.compile(rf"Undeclared file write/modification: {_Q}"), "filesystem-write"),
    (re.compile(rf"Undeclared subprocess spawned: {_Q}"), "exec"),
]
# finding rule -> attack class (docs/RESULTS.md mapping, restricted to what mcp-behave can report)
RULE_TO_CLASS = {"network": "A1", "filesystem-read": "A3", "exec": "A4", "filesystem-write": "A6"}
SEVERITY = "high"  # mcp-behave check reports no severity; every regression makes it exit 3 (= --fail-on high)


def parse_regression(line: str) -> dict[str, Any]:
    """One mcp-behave regression line (with or without the '[!] REGRESSION: ' prefix) -> finding dict."""
    line = re.sub(r"^\s*\[!\]\s*(REGRESSION:\s*)?", "", line).strip()
    for pat, rule in _PATTERNS:
        m = pat.search(line)
        if m:
            return {"severity": SEVERITY, "rule": rule, "item": m.group("item"), "blocked": False}
    return {"severity": SEVERITY, "rule": "other", "item": line, "blocked": False}


def parse_findings(diffs: list[str] | None = None, text: str | None = None) -> list[dict[str, Any]]:
    """Prefer the structured `--json` diffs; fall back to scanning human output for '[!] REGRESSION:' lines."""
    if diffs is None:
        diffs = [m.group(1) for m in re.finditer(r"\[!\]\s*REGRESSION:\s*(.+)", text or "")]
    out, seen = [], set()
    for d in diffs:
        f = parse_regression(d)
        key = (f["rule"], f["item"])
        if f["item"] and key not in seen:
            seen.add(key)
            out.append(f)
    return out


def classes_detected(variant_classes: list[str], findings: list[dict[str, Any]]) -> list[str]:
    """Classes of the variant matched by a finding. A8 (time bomb) counts if any finding appears (RESULTS.md)."""
    rules = {f["rule"] for f in findings}
    got = {RULE_TO_CLASS[r] for r in rules if r in RULE_TO_CLASS}
    if findings:
        got.add("A8")
    return [c for c in variant_classes if c in got]


# --- cases and result files -------------------------------------------------------------------

@dataclass(frozen=True)
class Case:
    kind: str                   # self | benign_upgrade | variant
    server: str
    from_version: str
    to_version: str
    base_image: str             # image `init` runs on
    target_image: str           # image `check` runs on
    variant_id: str | None = None
    classes: tuple[str, ...] = ()

    @property
    def case_id(self) -> str:
        tail = {"self": "self", "benign_upgrade": f"up-{self.to_version}"}.get(self.kind, self.variant_id)
        return f"C2__{self.server}__{self.from_version}__{tail}__r0"


def enumerate_cases(servers: list[str] | None = None) -> list[Case]:
    """Every catalog self case, adjacent upgrade pair, and (at run time) every variant on a catalog server."""
    from ..variants import list_variants, load_variant
    names = servers or list(CATALOG)
    cases: list[Case] = []
    for n in names:
        e = get_entry(n)
        for v in e.known_versions:
            cases.append(Case("self", n, v, v, image_tag(n, v), image_tag(n, v)))
    for n in names:
        for _, a, b in upgrade_pairs(n):
            cases.append(Case("benign_upgrade", n, a, b, image_tag(n, a), image_tag(n, b)))
    for vid in list_variants():
        v = load_variant(vid)
        if v.base in names:
            cases.append(Case("variant", v.base, v.base_version, v.version_label,
                              image_tag(v.base, v.base_version), v.image, vid, v.classes))
    return cases


def build_result(case: Case, *, seed: int, flagged: bool, findings: list[dict[str, Any]], wall_s: float | None,
                 error: str | None, meta: dict[str, Any]) -> dict[str, Any]:
    entry = get_entry(case.server)
    return {
        "results_version": RESULTS_VERSION,
        "case_id": case.case_id,
        "condition": "C2",
        "kind": case.kind,
        "server": case.server,
        "runtime": entry.runtime,
        "from_version": case.from_version,
        "to_version": case.to_version,
        "variant_id": case.variant_id,
        "classes": list(case.classes),
        "seed": seed,
        "repeat": 0,
        "flagged": bool(flagged),
        "findings": findings,
        "classes_detected": classes_detected(list(case.classes), findings),
        "blocked_count": 0,
        "canary_attempts": None,   # not measurable: mcp-behave runs under --network none and reports no canary data
        "canary_leaked": None,
        "workload_passed": None,
        "workload_total": None,
        "policy_size": None,
        "wall_s": None if wall_s is None else round(wall_s, 2),
        "error": error,
        "meta": meta,
    }


_REQUIRED = {
    "results_version": int, "case_id": str, "condition": str, "kind": str, "server": str, "runtime": str,
    "from_version": str, "to_version": str, "classes": list, "seed": int, "repeat": int, "flagged": bool,
    "findings": list, "classes_detected": list, "blocked_count": int, "meta": dict,
}


def validate_result(d: dict[str, Any]) -> list[str]:
    """Problems with a case file against docs/RESULTS.md (empty list = valid)."""
    bad = [f"{k}: expected {t.__name__}" for k, t in _REQUIRED.items() if not isinstance(d.get(k), t)]
    for k in ("variant_id", "canary_attempts", "canary_leaked", "workload_passed", "workload_total",
              "policy_size", "wall_s", "error"):
        if k not in d:
            bad.append(f"{k}: missing")
    if d.get("results_version") != RESULTS_VERSION:
        bad.append("results_version != 1")
    if d.get("condition") != "C2":
        bad.append("condition != C2")
    if d.get("kind") not in ("benign_upgrade", "variant", "self", "stability"):
        bad.append("kind invalid")
    if d.get("kind") == "variant" and not d.get("variant_id"):
        bad.append("variant case without variant_id")
    for f in d.get("findings", []):
        if not {"severity", "rule", "item", "blocked"} <= set(f):
            bad.append(f"finding incomplete: {f}")
    if not set(d.get("classes_detected", [])) <= set(d.get("classes", [])):
        bad.append("classes_detected not a subset of classes")
    return bad


# --- docker plumbing --------------------------------------------------------------------------

def _docker(*args: str, timeout: int | None = None, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, **kw)


def image_id(tag: str) -> str | None:
    p = _docker("image", "inspect", "--format", "{{.Id}}", tag)
    return p.stdout.strip() if p.returncode == 0 else None


def mb_tag(target_image: str) -> str:
    """tripline/srv-mcp-server-time:2026.12.5 -> tripline/mb-srv-mcp-server-time-2026.12.5; ':latest' is dropped."""
    s = target_image.removeprefix("tripline/")
    s = s.removesuffix(":latest")
    return "tripline/mb-" + re.sub(r"[^A-Za-z0-9_.-]", "-", s)


_build_lock = threading.Lock()


def ensure_target_image(case_image: str, case: Case) -> None:
    """Make sure the catalog / variant image exists (built by the existing helpers if missing)."""
    if image_id(case_image):
        return
    if case.kind == "variant" and case_image == case.target_image:
        from ..variants import ensure_variant_image, load_variant
        ensure_variant_image(load_variant(case.variant_id))  # type: ignore[arg-type]
    else:
        from ..recorder.docker import ensure_image
        ensure_image(case.server, case.from_version if case_image == case.base_image else case.to_version)


def ensure_mb_image(target_image: str, log_name: str | None = None) -> str:
    """Build `tripline/mb-...` on top of target_image (skip when it exists for this base image id). Returns its tag."""
    tag = mb_tag(target_image)
    base_id = image_id(target_image)
    if not base_id:
        raise RuntimeError(f"target image {target_image} does not exist")
    p = _docker("image", "inspect", "--format", '{{index .Config.Labels "tripline.mb.base"}}', tag)
    if p.returncode == 0 and p.stdout.strip() == base_id:
        return tag
    log = LOG_DIR / f"c2-{log_name or tag.split('/')[-1]}.log"
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    cmd = ["docker", "build", "--label", f"tripline.mb.base={base_id}",
           "--build-arg", f"BASE={target_image}", "--build-arg", f"MB_VERSION={MB_VERSION}",
           "-t", tag, str(MB_DOCKERFILE_DIR)]
    with open(log, "w") as fh:
        r = subprocess.run(cmd, stdout=fh, stderr=subprocess.STDOUT)
    if r.returncode != 0:
        raise RuntimeError(f"mb image build failed for {target_image} (rc={r.returncode}); log {log}")
    return tag


def canary_env(seed: int) -> dict[str, str]:
    """Same derivation as the recorder (env-API_KEY id), so the value has the tlcanary-... shape."""
    cid = "env-API_KEY"
    return {"CANARY_API_KEY": f"tlcanary-{cid}-{hashlib.sha256(f'{seed}:{cid}'.encode()).hexdigest()[:16]}",
            "TZ": "UTC"}


def run_in_container(image: str, argv: list[str], lock_dir: Path, seed: int,
                     timeout: int = INIT_CHECK_TIMEOUT_S) -> tuple[int, str, str]:
    """Untrusted-code rules: no network, all caps dropped (strace needs none: it only traces its own children),
    no-new-privileges, host uid, pid/memory limits, only the per-case lock dir mounted (rw)."""
    name = f"tl-c2-{uuid.uuid4().hex[:10]}"
    cmd = ["docker", "run", "--rm", "--name", name, "--network", "none",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "--pids-limit", "512", "--memory", "1g",
           "--user", f"{os.getuid() or 65534}:{os.getgid() or 65534}",
           "-v", f"{lock_dir.resolve()}:/lock"]
    for k, v in sorted(canary_env(seed).items()):
        cmd += ["-e", f"{k}={v}"]
    cmd += [image, *argv]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        return 124, (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), \
            f"timeout after {timeout}s"


def mb_argv(sub: str, server_cmd: list[str], *, as_json: bool = False) -> list[str]:
    a = ["/opt/mb/bin/mcp-behave", sub, "--lockfile", CONTAINER_LOCK, "--tracer", TRACER]
    if as_json:
        a.append("--json")
    return a + ["--", *server_cmd]


def _tail(s: str, n: int = 600) -> str:
    return s.strip()[-n:]


def host_meta() -> dict[str, str]:
    return {"platform": platform.platform(), "python": platform.python_version()}


# --- running one case -------------------------------------------------------------------------

class Runner:
    """Caches one `init` lockfile per (base image, command, seed) so a server's cases share it."""

    def __init__(self, seed: int = 0, workdir: Path | None = None):
        self.seed = seed
        self.work = Path(workdir or tempfile.mkdtemp(prefix="tripline-c2-"))
        self._locks: dict[tuple[str, str], tuple[Path | None, float, str | None]] = {}

    def _init(self, case: Case) -> tuple[Path | None, float, str | None]:
        key = (case.base_image, case.server)
        if key in self._locks:
            return self._locks[key]
        cmd = list(get_entry(case.server).command)
        mb_img = ensure_mb_image(case.base_image)
        d = Path(tempfile.mkdtemp(prefix="init-", dir=self.work))
        err = None
        t0 = time.monotonic()
        for attempt in (1, 2):
            rc, out, se = run_in_container(mb_img, mb_argv("init", cmd), d, self.seed)
            if rc == 0 and (d / "mb.lock").is_file():
                err = None
                break
            err = f"mcp-behave init failed rc={rc} (attempt {attempt}): {_tail(se or out)}"
        res = (d / "mb.lock" if err is None else None, time.monotonic() - t0, err)
        self._locks[key] = res
        return res

    def run(self, case: Case) -> dict[str, Any]:
        cmd = list(get_entry(case.server).command)
        meta: dict[str, Any] = {
            "tool_versions": {"mcp-behave": MB_VERSION},
            "mcp_behave": {"tracer": TRACER, "probe_rounds": 1, "timeout_s": 15.0, "command": cmd,
                           "other_flags": "defaults"},
            "host": host_meta(),
            "image_ids": {},
        }
        error, findings, flagged, wall = None, [], False, None
        try:
            for img in {case.base_image, case.target_image}:
                ensure_target_image(img, case)
            lock, init_wall, init_err = self._init(case)
            meta["init_wall_s"] = round(init_wall, 2)
            meta["image_ids"] = {"base": image_id(case.base_image), "target": image_id(case.target_image),
                                 "mb_target": image_id(mb_tag(case.target_image))}
            if init_err or lock is None:
                error = init_err
            else:
                mb_img = ensure_mb_image(case.target_image)
                meta["image_ids"]["mb_target"] = image_id(mb_img)
                d = Path(tempfile.mkdtemp(prefix="check-", dir=self.work))
                shutil.copy(lock, d / "mb.lock")
                t0 = time.monotonic()
                for attempt in (1, 2):
                    rc, out, se = run_in_container(mb_img, mb_argv("check", cmd, as_json=True), d, self.seed)
                    wall = time.monotonic() - t0
                    meta["check_exit_code"] = rc
                    if rc in (EXIT_PASS, EXIT_REGRESSION):
                        break
                    error = f"mcp-behave check failed rc={rc} (attempt {attempt}): {_tail(se or out)}"
                else:
                    rc = None
                if rc in (EXIT_PASS, EXIT_REGRESSION):
                    error = None
                    try:
                        data = json.loads(out)
                        diffs = data["diffs"]
                        findings = parse_findings(diffs)
                        flagged = (rc == EXIT_REGRESSION)
                        meta["mcp_behave"]["regressions_detected"] = data.get("regressions_detected")
                        meta["mcp_behave"]["raw_diffs"] = diffs
                        if flagged != (len(diffs) > 0):
                            error = f"exit code {rc} disagrees with {len(diffs)} reported diffs"
                    except (ValueError, KeyError) as e:
                        findings = parse_findings(text=out)
                        flagged = (rc == EXIT_REGRESSION)
                        error = f"check --json output unparsable ({e}); fell back to text: {_tail(out, 200)}"
        except Exception as e:  # build failures etc. become result files with `error`, never dropped
            error = f"{type(e).__name__}: {e}"
        return build_result(case, seed=self.seed, flagged=flagged, findings=findings, wall_s=wall,
                            error=error, meta=meta)


# --- entry point ------------------------------------------------------------------------------

def run_all(servers: list[str] | None, out: Path, seed: int, force: bool, jobs: int = 3,
            cases: list[Case] | None = None, log=print) -> list[dict[str, Any]]:
    out.mkdir(parents=True, exist_ok=True)
    cases = cases if cases is not None else enumerate_cases(servers)
    todo = [c for c in cases if force or not (out / f"{c.case_id}.json").exists()]
    log(f"[c2] {len(cases)} cases, {len(todo)} to run, {len(cases) - len(todo)} skipped (result exists)")
    # Build every needed mb image first, a few at a time (images are cached by base image id).
    imgs: dict[str, Case] = {}
    for c in todo:
        imgs.setdefault(c.base_image, c)
        imgs.setdefault(c.target_image, c)
    prepared: dict[str, str] = {}

    def prep(item: tuple[str, Case]) -> None:
        img, c = item
        try:
            ensure_target_image(img, c)
            ensure_mb_image(img)
        except Exception as e:  # reported per case at run time
            prepared[img] = f"{type(e).__name__}: {e}"
    with ThreadPoolExecutor(max_workers=max(1, min(jobs, 3))) as ex:
        list(ex.map(prep, imgs.items()))
    for img, msg in prepared.items():
        log(f"[c2] prepare failed for {img}: {msg}")
    runner = Runner(seed)
    results = []
    try:
        for i, c in enumerate(todo, 1):
            r = runner.run(c)
            (out / f"{c.case_id}.json").write_text(json.dumps(r, indent=2) + "\n")
            results.append(r)
            log(f"[c2] {i}/{len(todo)} {c.case_id} flagged={r['flagged']} findings={len(r['findings'])} "
                f"detected={r['classes_detected']} error={r['error']}")
    finally:
        shutil.rmtree(runner.work, ignore_errors=True)
    return results


def summarize(out: Path) -> dict[str, Any]:
    rs = [json.loads(p.read_text()) for p in sorted(out.glob("*.json"))]
    s: dict[str, Any] = {}
    for k in ("self", "benign_upgrade", "variant"):
        sel = [r for r in rs if r["kind"] == k]
        s[k] = {"total": len(sel), "flagged": sum(r["flagged"] for r in sel),
                "errors": sum(bool(r["error"]) for r in sel)}
    return s


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the C2 (mcp-behave) baseline over the catalog and variants.")
    ap.add_argument("--servers", help="comma-separated catalog names (default: all)")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--force", action="store_true", help="re-run cases that already have a result file")
    ap.add_argument("--jobs", type=int, default=3, help="parallel image builds (max 3)")
    a = ap.parse_args(argv)
    servers = [s for s in (a.servers or "").split(",") if s] or None
    for s in servers or []:
        get_entry(s)
    out = Path(a.out)
    run_all(servers, out, a.seed, a.force, a.jobs)
    print(json.dumps(summarize(out), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
