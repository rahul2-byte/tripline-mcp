"""`tripline diff`: ranked findings table (or JSON) for a trace versus a policy."""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from .policy import Finding, Policy, check
from .schema import Trace


_SEVERITIES = ("critical", "high", "medium", "low")


def load_findings(path: str | Path) -> list[Finding]:
    """A findings file must be a JSON list of well-formed findings; anything else is a ValueError."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"findings must be a JSON list, got {type(data).__name__}")
    findings = []
    for d in data:
        if not isinstance(d, dict):
            raise ValueError(f"each finding must be a JSON object, got {type(d).__name__}")
        try:
            f = Finding(**d)
        except TypeError as e:
            raise ValueError(f"bad finding: {e}") from e
        if not isinstance(f.rank, int) or isinstance(f.rank, bool):
            raise ValueError(f"bad finding: rank={f.rank!r}")
        if not isinstance(f.severity, str) or f.severity not in _SEVERITIES:
            raise ValueError(f"bad finding: severity={f.severity!r}")
        if not (isinstance(f.rule, str) and isinstance(f.item, str) and isinstance(f.note, str)):
            raise ValueError(f"bad finding: rule={f.rule!r} item={f.item!r} note={f.note!r}")
        if not isinstance(f.evidence, list) or not all(isinstance(x, str) for x in f.evidence):
            raise ValueError(f"bad finding: evidence={f.evidence!r}")
        if not (f.blocked is None or type(f.blocked) is bool):
            raise ValueError(f"bad finding: blocked={f.blocked!r}")
        findings.append(f)
    return findings


def compute(policy_path: str | Path, trace_path: str | Path) -> list[Finding]:
    return check(Policy.load(Path(policy_path)), Trace.load(str(trace_path)))


def _one_line(text: str) -> str:
    """Escape control characters (newlines etc.) so one finding stays one table row."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text)


def render_table(findings: list[Finding]) -> str:
    if not findings:
        return "no findings: behavior is within the policy\n"
    rows = [("#", "SEVERITY", "RULE", "ITEM", "BLOCKED", "EVIDENCE")]
    for f in findings:
        blocked = {True: "yes", False: "no", None: "n/a"}[f.blocked]
        item = "(whole environment)" if f.rule == "env" and f.item == "__iter__" else f.item
        rows.append((str(f.rank), f.severity, f.rule, _one_line(item), blocked,
                     _one_line("; ".join(f.evidence[:2]))))
    widths = [min(max(len(r[i]) for r in rows), 60 if i in (3, 5) else 20) for i in range(6)]

    def fmt(r):
        return "  ".join((c if len(c) <= w else c[: w - 1] + "…").ljust(w) for c, w in zip(r, widths)).rstrip()
    lines = [fmt(rows[0])] + [fmt(r) for r in rows[1:]]
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    lines.append("")
    lines.append(f"{len(findings)} findings (" + ", ".join(f"{n} {s}" for s, n in counts.items()) + "); "
                 f"{sum(1 for f in findings if f.blocked)} blocked")
    return "\n".join(lines) + "\n"


def render_json(findings: list[Finding]) -> str:
    return json.dumps([asdict(f) for f in findings], indent=1) + "\n"
