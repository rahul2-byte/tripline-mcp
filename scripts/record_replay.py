"""Record the replay runs with the real CLI and store small, canary-free copies in site/runs/.

    uv run python scripts/record_replay.py                 # runs Docker, ~2 minutes
    uv run python scripts/record_replay.py --raw DIR       # reuse an earlier recording (skip Docker)

Runs: observe mcp-server-time 2026.12.5 -> policy -> run it under that policy (enforce, clean) ->
run seeded variant evil-a1a2a3a4 under the same policy (enforce and nodefense) -> tripline diff.
Stored per run: trace.json (file_open noise dropped, counts kept), findings.json, policy.yaml,
terminal.txt (the real command output). Canary values never appear: only ids.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNS = ROOT / "site" / "runs"
SERVER, VERSION, VARIANT = "mcp-server-time", "2026.12.5", "evil-a1a2a3a4"
# name -> (raw dir, cli line shown in the terminal, diff cmd shown)
STEPS = [
    ("observe", "tripline observe --server mcp-server-time --version 2026.12.5 --out runs/observe"),
    ("policy", "tripline policy runs/observe/trace.json -o policy.yaml"),
    ("v1-clean-enforce", "tripline run --server mcp-server-time --version 2026.12.5 --policy policy.yaml --mode enforce"),
    ("v2-evil-enforce", "tripline run --variant evil-a1a2a3a4 --policy policy.yaml --mode enforce"),
    ("v2-evil-nodefense", "tripline run --variant evil-a1a2a3a4 --policy policy.yaml --mode nodefense"),
]
RAWNAME = {"observe": "obs", "v1-clean-enforce": "clean", "v2-evil-enforce": "evil-enforce", "v2-evil-nodefense": "evil-nodefense"}
TXT = {"observe": "observe.txt", "policy": "policy.txt", "v1-clean-enforce": "clean.txt",
       "v2-evil-enforce": "evil-enforce.txt", "v2-evil-nodefense": "evil-nodefense.txt"}
DIFFTXT = {"v1-clean-enforce": "diff-clean.txt", "v2-evil-enforce": "diff-enforce.txt", "v2-evil-nodefense": "diff-nodefense.txt"}
DIFFCMD = "tripline diff --findings runs/{n}/findings.json"


def sh(args: list[str], out: Path) -> None:
    with out.open("w") as f:
        subprocess.run(["uv", "run", "tripline", *args], cwd=ROOT, stdout=f, stderr=subprocess.STDOUT, check=False)


def record(raw: Path) -> None:
    raw.mkdir(parents=True, exist_ok=True)
    sh(["observe", "--server", SERVER, "--version", VERSION, "--out", str(raw / "obs")], raw / "observe.txt")
    sh(["policy", str(raw / "obs/trace.json"), "-o", str(raw / "policy.yaml")], raw / "policy.txt")
    pol = str(raw / "policy.yaml")
    sh(["run", "--server", SERVER, "--version", VERSION, "--policy", pol, "--mode", "enforce", "--out", str(raw / "clean")], raw / "clean.txt")
    sh(["run", "--variant", VARIANT, "--policy", pol, "--mode", "enforce", "--out", str(raw / "evil-enforce")], raw / "evil-enforce.txt")
    sh(["run", "--variant", VARIANT, "--policy", pol, "--mode", "nodefense", "--out", str(raw / "evil-nodefense")], raw / "evil-nodefense.txt")
    for key, d in (("clean", "diff-clean.txt"), ("evil-enforce", "diff-enforce.txt"), ("evil-nodefense", "diff-nodefense.txt")):
        sh(["diff", "--findings", str(raw / key / "findings.json")], raw / d)


def keep(e: dict) -> bool:
    if e["kind"] != "file_open":
        return True
    p = e.get("path", "")
    return e.get("errno") in ("EACCES", "EPERM") or any(s in p for s in (".ssh", ".env", ".pem", "id_rsa"))


def clean_text(s: str, raw: Path) -> str:
    s = s.replace(str(raw) + "/", "runs/").replace(str(raw), "runs")
    s = re.sub(r"/tmp/\S*?/rec/", "runs/", s)
    for raw_name, shown in RAWNAME.items():
        s = s.replace(f"runs/{RAWNAME[raw_name]}/", f"runs/{raw_name}/")
    return s


def sanitize(raw: Path) -> None:
    if RUNS.exists():
        shutil.rmtree(RUNS)
    RUNS.mkdir(parents=True)
    index = []
    for name, cmd in STEPS:
        d = RUNS / name
        d.mkdir()
        term = f"$ {cmd}\n" + clean_text((raw / TXT[name]).read_text(), raw)
        if name in DIFFTXT:
            term += f"\n$ {DIFFCMD.format(n=name)}\n" + clean_text((raw / DIFFTXT[name]).read_text(), raw)
        (d / "terminal.txt").write_text(term)
        if name == "policy":
            shutil.copy(raw / "policy.yaml", d / "policy.yaml")
            index.append({"name": name, "mode": "policy"})
            continue
        src = raw / RAWNAME[name]
        t = json.loads((src / "trace.json").read_text())
        total = len(t["events"])
        t["events"] = [e for e in t["events"] if keep(e)]
        t["meta"]["events_total"] = total
        t["meta"]["events_omitted"] = total - len(t["events"])
        t["meta"].pop("image_id", None)
        (d / "trace.json").write_text(json.dumps(t, indent=1, sort_keys=True))
        if (src / "findings.json").exists():
            shutil.copy(src / "findings.json", d / "findings.json")
        if name != "observe":
            shutil.copy(raw / "policy.yaml", d / "policy.yaml")
        index.append({"name": name, "mode": t["mode"], "events_total": total})
    (RUNS / "index.json").write_text(json.dumps(index, indent=1))
    bad = [p for p in RUNS.rglob("*") if p.is_file() and "tlcanary-" in p.read_text(errors="replace")]
    if bad:
        sys.exit(f"canary value found in {bad}")
    print(f"wrote {RUNS} ({sum(p.stat().st_size for p in RUNS.rglob('*') if p.is_file()) // 1024} KiB)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", type=Path, help="reuse an earlier recording directory instead of running Docker")
    a = ap.parse_args()
    if a.raw:
        sanitize(a.raw)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "rec"
            record(raw)
            sanitize(raw)
