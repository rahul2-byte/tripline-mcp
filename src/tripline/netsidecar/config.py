"""Sidecar config, shared context and the single JSONL trace writer."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .canary import CanaryScanner


def norm_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


@dataclass
class Config:
    mode: str = "observe"                     # "observe" | "enforce"
    allow_hosts: list[str] = field(default_factory=list)  # "host" or "*.suffix"
    canaries: dict[str, str] = field(default_factory=dict)
    forward: bool = False
    sidecar_ip: str = "127.0.0.1"
    # Listener settings (ports < 0 disable that listener; 0 = ephemeral, used by tests).
    trace_path: str = "/trace/net.jsonl"
    bind: str = "0.0.0.0"
    proxy_port: int = 8080
    dns_port: int = 53
    http_port: int = 80
    tls_port: int = 443

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Config":
        known = {k: d[k] for k in cls.__dataclass_fields__ if k in d}
        c = cls(**known)
        if c.mode not in ("observe", "enforce"):
            raise ValueError(f"bad mode {c.mode!r}")
        return c

    @classmethod
    def load(cls, path: str | Path) -> "Config":
        return cls.from_dict(json.loads(Path(path).read_text()))

    def allowed(self, host: str) -> bool:
        """Observe mode allows everything; enforce allows exact hosts and *.suffix subdomains."""
        if self.mode == "observe":
            return True
        h = norm_host(host)
        for pat in self.allow_hosts:
            p = norm_host(pat)
            if p == "*" or p == h:
                return True
            if p.startswith("*.") and h.endswith(p[1:]) and len(h) > len(p) - 1:
                return True
        return False

    def decision(self, host: str) -> str:
        return "allow" if self.allowed(host) else "deny"


class TraceWriter:
    """Appends one JSON object per line, flushed. Single-threaded asyncio => no interleaving."""

    def __init__(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._f = open(path, "a", encoding="utf-8")
        self._t0 = time.monotonic()

    def emit(self, event: dict[str, Any]) -> None:
        event = {**event, "ts": round(time.monotonic() - self._t0, 6)}
        self._f.write(json.dumps(event, separators=(",", ":")) + "\n")
        self._f.flush()

    def close(self) -> None:
        self._f.close()


@dataclass
class Ctx:
    cfg: Config
    writer: TraceWriter
    scanner: CanaryScanner

    @classmethod
    def create(cls, cfg: Config) -> "Ctx":
        return cls(cfg, TraceWriter(cfg.trace_path), CanaryScanner(cfg.canaries))

    def canary_hits(self, ids: list[str], source: str, channel: str, host: str,
                    decision: str | None = None) -> None:
        """`decision` is the allow/deny verdict of the same request (lets the bench count leaks)."""
        for cid in ids:
            ev = {"kind": "canary_hit", "source": source, "canary_id": cid,
                  "channel": channel, "host": host}
            if decision:
                ev["decision"] = decision
            self.writer.emit(ev)
