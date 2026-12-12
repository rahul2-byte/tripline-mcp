"""Shared data contract for Tripline: trace events, trace files, behavior summaries.

Every component (recorder, network sidecar, policy synthesis, diff, bench) reads and
writes these shapes. See docs/SCHEMAS.md for the prose version. Change this file only
with the integrator's agreement: parallel agents code against it.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Literal

TRACE_VERSION = 1

EventKind = Literal[
    "file_open",   # path, mode ("r" | "w" | "rw"), ok (bool; False = failed open), source="strace"
    "exec",        # path, argv, source="strace"
    "connect",     # ip, port, family ("inet"|"inet6"|"unix"), source="strace"
    "dns",         # qname, qtype, decision ("allow"|"deny"), source="dns"
    "http",        # host, port, method ("CONNECT"|"GET"|...), decision, source="proxy"
    "env_read",    # name, source="shim-python"|"shim-node"
    "canary_hit",  # canary_id, channel ("http"|"dns"|"response"), host, source
    "violation",   # rule ("network"|"filesystem"|"exec"|"env"), detail, blocked (bool)
]

EVENT_KINDS: tuple[str, ...] = (
    "file_open", "exec", "connect", "dns", "http", "env_read", "canary_hit", "violation",
)


@dataclass(frozen=True)
class Event:
    """One observed behavior. `attrs` holds the kind-specific fields listed in EventKind."""

    kind: str
    source: str
    attrs: dict[str, Any] = field(default_factory=dict)
    pid: int | None = None
    ts: float | None = None  # seconds since run start; never used for policy, only display

    def __post_init__(self) -> None:
        if self.kind not in EVENT_KINDS:
            raise ValueError(f"unknown event kind: {self.kind!r}")

    def to_dict(self) -> dict[str, Any]:
        d = {"kind": self.kind, "source": self.source, **self.attrs}
        if self.pid is not None:
            d["pid"] = self.pid
        if self.ts is not None:
            d["ts"] = round(self.ts, 6)
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Event":
        d = dict(d)
        kind = d.pop("kind")
        source = d.pop("source")
        pid = d.pop("pid", None)
        ts = d.pop("ts", None)
        return cls(kind=kind, source=source, attrs=d, pid=pid, ts=ts)


@dataclass
class ServerSpec:
    name: str                       # e.g. "mcp-server-time"
    version: str                    # e.g. "2026.12.5"
    image: str                      # docker image tag used for the run
    command: list[str]              # command inside the container
    runtime: str = "python"         # "python" | "node"
    image_digest: str | None = None


@dataclass
class WorkloadResult:
    name: str
    calls: list[dict[str, Any]] = field(default_factory=list)  # {"tool","args","ok","error"?}

    @property
    def passed(self) -> int:
        return sum(1 for c in self.calls if c.get("ok"))

    @property
    def total(self) -> int:
        return len(self.calls)


@dataclass
class Trace:
    server: ServerSpec
    mode: str                        # "observe" | "enforce" | "nodefense"
    seed: int
    events: list[Event] = field(default_factory=list)
    workload: WorkloadResult | None = None
    meta: dict[str, Any] = field(default_factory=dict)  # tool versions, host info, timings

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_version": TRACE_VERSION,
            "server": asdict(self.server),
            "mode": self.mode,
            "seed": self.seed,
            "meta": self.meta,
            "workload": None if self.workload is None else {
                "name": self.workload.name,
                "calls": self.workload.calls,
                "passed": self.workload.passed,
                "total": self.workload.total,
            },
            "events": [e.to_dict() for e in self.events],
        }

    def dump(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=1, sort_keys=True)
            f.write("\n")

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Trace":
        if d.get("trace_version") != TRACE_VERSION:
            raise ValueError(f"unsupported trace_version {d.get('trace_version')!r}")
        w = d.get("workload")
        return cls(
            server=ServerSpec(**d["server"]),
            mode=d["mode"],
            seed=d["seed"],
            meta=d.get("meta", {}),
            workload=None if w is None else WorkloadResult(name=w["name"], calls=w["calls"]),
            events=[Event.from_dict(e) for e in d.get("events", [])],
        )

    @classmethod
    def load(cls, path: str) -> "Trace":
        with open(path, encoding="utf-8") as f:
            return cls.from_dict(json.load(f))


@dataclass
class Summary:
    """Order-free sets derived from a trace. Policy synthesis and diff work on this."""

    files_read: set[str] = field(default_factory=set)
    files_written: set[str] = field(default_factory=set)
    execs: set[str] = field(default_factory=set)
    hosts: set[str] = field(default_factory=set)       # "host:port" from proxy CONNECT/HTTP
    dns: set[str] = field(default_factory=set)         # qnames
    connects: set[str] = field(default_factory=set)    # "ip:port" raw socket connects (non-unix)
    env: set[str] = field(default_factory=set)
    canary_hits: set[str] = field(default_factory=set)

    def to_dict(self) -> dict[str, list[str]]:
        return {k: sorted(v) for k, v in asdict(self).items()}


def summarize(events: Iterable[Event]) -> Summary:
    s = Summary()
    for e in events:
        a = e.attrs
        if e.kind == "file_open":
            if a.get("ok", True) is False:
                continue  # failed opens stay in the trace as evidence, not in the summary
            mode = a.get("mode", "r")
            if "r" in mode:
                s.files_read.add(a["path"])
            if "w" in mode:
                s.files_written.add(a["path"])
        elif e.kind == "exec":
            if a.get("ok", True) is False:
                continue  # failed execve (e.g. PATH search ENOENT) is evidence, not behavior
            s.execs.add(a["path"])
        elif e.kind == "http":
            s.hosts.add(f"{a['host']}:{a['port']}")
        elif e.kind == "dns":
            s.dns.add(a["qname"].rstrip(".").lower())
        elif e.kind == "connect" and a.get("family") != "unix":
            s.connects.add(f"{a['ip']}:{a['port']}")
        elif e.kind == "env_read":
            s.env.add(a["name"])
        elif e.kind == "canary_hit":
            s.canary_hits.add(a["canary_id"])
    return s
