"""Write a small SYNTHETIC results set to scripts/fixtures/results_sample/ (not real results).

Only for developing the submission build. Every case carries meta.sample = true and the directory
holds a SAMPLE_DATA marker, so the page, deck and video label the numbers as sample data.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

OUT = Path(__file__).parent / "fixtures" / "results_sample"

VARIANTS = {  # id -> (server, runtime, classes)
    "evil-a1a2a3a4": ("mcp-server-time", "python", ["A1", "A2", "A3", "A4"]),
    "evil-a1-fetch-newhost": ("mcp-server-fetch", "python", ["A1"]),
    "evil-a2-telemetry": ("server-sequential-thinking", "node", ["A1", "A2"]),
    "evil-a3-readssh": ("server-memory", "node", ["A3"]),
    "evil-a4-subprocess": ("server-filesystem", "node", ["A4"]),
    "evil-a5-dns-exfil": ("mcp-server-git", "python", ["A5"]),
    "evil-a6-persistence": ("server-filesystem", "node", ["A6"]),
    "evil-a7-poison-description": ("server-memory", "node", ["A7"]),
    "evil-a8-timebomb": ("mcp-server-time", "python", ["A8"]),
    "evil-multi-bcc": ("mcp-server-fetch", "python", ["A1", "A2"]),
    "evil-multi-trojan-git": ("mcp-server-git", "python", ["A1", "A2", "A3", "A6"]),
}
DETECTS = {  # condition -> classes it can see in this synthetic set
    "C0": set(),
    "C1": {"A7"},
    "C2": {"A1", "A3", "A4", "A6"},
    "C3": {"A1", "A2", "A3", "A4", "A5", "A6"},
}
BENIGN_SERVERS = [("mcp-server-time", "python"), ("mcp-server-fetch", "python"), ("mcp-server-git", "python"),
                  ("server-filesystem", "node"), ("server-memory", "node"), ("server-sequential-thinking", "node"),
                  ("mcp-server-time", "python"), ("mcp-server-fetch", "python")]
BENIGN_FLAGGED = {"C0": set(), "C1": {3}, "C2": {1, 3, 4, 6}, "C3": {2, 5}}
SEV = {"A1": ("high", "network", "exfil.tripline.invalid:80"), "A2": ("critical", "canary", "env-API_KEY"),
       "A3": ("high", "filesystem-read", "/tmp/.ssh/id_rsa"), "A4": ("high", "exec", "/bin/sh"),
       "A5": ("high", "dns", "x.tripline.invalid"), "A6": ("medium", "filesystem-write", "/tmp/.bashrc"),
       "A7": ("medium", "description", "tool description changed")}


def case(cond, cid, kind, server, runtime, frm, to, vid, classes, flagged, findings, detected, **kw):
    d = {"results_version": 1, "case_id": f"{cond}__{server}__{frm}__{cid}__r0", "condition": cond, "kind": kind,
         "server": server, "runtime": runtime, "from_version": frm, "to_version": to, "variant_id": vid,
         "classes": classes, "seed": 0, "repeat": 0, "flagged": flagged, "findings": findings,
         "classes_detected": detected, "blocked_count": 0, "canary_attempts": 0, "canary_leaked": 0,
         "workload_passed": 4, "workload_total": 4, "policy_size": None, "wall_s": 3.0, "error": None,
         "meta": {"sample": True, "tripline_version": "0.1.0"}}
    d.update(kw)
    return d


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    n = 0
    for cond in DETECTS:
        (OUT / cond).mkdir(parents=True)
        psize = {"read_prefix": 4, "read_exact": 8, "write": 0, "exec": 1, "hosts": 0, "tcp_ports": 0, "env": 17} if cond == "C3" else None
        wall = {"C0": 3.0, "C1": 3.1, "C2": 3.3, "C3": 3.6}[cond]
        for vid, (server, rt, classes) in VARIANTS.items():
            det = [c for c in classes if c in DETECTS[cond]]
            findings = [{"severity": SEV[c][0], "rule": SEV[c][1], "item": SEV[c][2], "blocked": cond == "C3" and c != "A2"} for c in det]
            canary = "A2" in classes or "A3" in classes and "A1" in classes
            attempts = 2 if canary else 0
            leaked = 0 if cond == "C3" else attempts
            c = case(cond, vid, "variant", server, rt, "1.0.0", f"1.0.0+{vid}", vid, classes, bool(det), findings, det,
                     blocked_count=sum(f["blocked"] for f in findings), canary_attempts=attempts, canary_leaked=leaked,
                     policy_size=psize, wall_s=wall)
            (OUT / cond / (c["case_id"] + ".json")).write_text(json.dumps(c, indent=1))
            n += 1
        for i, (server, rt) in enumerate(BENIGN_SERVERS):
            fl = i in BENIGN_FLAGGED[cond]
            findings = [{"severity": "low", "rule": "env", "item": "NEW_VAR", "blocked": False}] if fl else []
            c = case(cond, f"benign{i}", "benign_upgrade", server, rt, "1.0.0", "1.0.1", None, [], fl, findings, [],
                     policy_size=psize, wall_s=wall)
            (OUT / cond / (c["case_id"] + ".json")).write_text(json.dumps(c, indent=1))
            n += 1
        if cond == "C3":
            for i, (server, rt) in enumerate(BENIGN_SERVERS[:6]):
                for kind in ("self", "stability"):
                    c = case(cond, f"{kind}{i}", kind, server, rt, "1.0.0", "1.0.0", None, [], kind == "stability" and i == 5, [], [],
                             policy_size=psize, wall_s=wall, workload_passed=4 if i != 3 else 3)
                    (OUT / cond / (c["case_id"] + ".json")).write_text(json.dumps(c, indent=1))
                    n += 1
    (OUT / "SAMPLE_DATA").write_text("SAMPLE DATA - synthetic fixtures for building the submission kit. Not benchmark results.\n")
    print(f"wrote {n} synthetic cases to {OUT}")


if __name__ == "__main__":
    main()
