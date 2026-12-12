"""Breakdowns the store has no query for: activity over time and who used what.

Reads new events only (by id) through `Store.events` and keeps running counts in memory.
"""
from __future__ import annotations

import threading
import time

from ..live import Store

WINDOWS = {"15m": 900, "1h": 3600, "24h": 86400, "all": 0}
# round bucket widths, so the axis reads "10 seconds" or "5 minutes", not "437 seconds"
_STEPS = (1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 43200, 86400, 604800)
_MAX_BUCKETS = 60
_MAX_PAIRS = 5000  # a hostile server can invent tool names without limit


class Aggregate:
    def __init__(self, store: Store):
        self.store = store
        self.lock = threading.Lock()
        self.last = 0
        self.times: dict[int, list[int]] = {}           # second -> [allow, warn, block, info]
        self.pairs: dict[tuple[str, ...], list[int]] = {}  # (agent, model, server, tool) -> [calls, warn, block, last]

    def _catch_up(self) -> None:
        while True:
            batch = self.store.events(after=self.last, limit=2000)
            for e in batch:
                self.last = e.id
                if e.kind == "tool_call" or e.decision in ("warn", "block"):
                    slot = self.times.setdefault(int(e.ts), [0, 0, 0, 0])
                    slot[("allow", "warn", "block", "info").index(e.decision)] += 1
                key = (e.agent, e.model, e.server, e.tool)
                if (e.tool or e.decision in ("warn", "block")) and (key in self.pairs or len(self.pairs) < _MAX_PAIRS):
                    row = self.pairs.setdefault(key, [0, 0, 0, 0])
                    row[0] += e.kind == "tool_call"
                    row[1] += e.decision == "warn"
                    row[2] += e.decision == "block"
                    row[3] = max(row[3], int(e.ts))
            if len(batch) < 2000:
                return

    def snapshot(self, window: str = "all") -> dict:
        if window not in WINDOWS:
            raise ValueError(f"unknown window: {window!r}")
        with self.lock:
            self._catch_up()
            now = int(time.time())
            span = WINDOWS[window]
            if span:
                start = now - span
            else:
                start = min(self.times, default=now)
                span = now - start
            step = next((s for s in _STEPS if span / s <= _MAX_BUCKETS), _STEPS[-1])
            first = start // step
            buckets = [{"t": i * step, "allow": 0, "warn": 0, "block": 0, "info": 0}
                       for i in range(first, max(first, now // step) + 1)] if self.times else []
            for second, counts in self.times.items():
                i = second // step - first
                if 0 <= i < len(buckets):
                    for key, n in zip(("allow", "warn", "block", "info"), counts):
                        buckets[i][key] += n
            usage = [{"agent": a, "model": m, "server": s, "tool": t, "calls": c, "warned": w, "blocked": b, "last": at}
                     for (a, m, s, t), (c, w, b, at) in self.pairs.items()]
        usage.sort(key=lambda r: (-r["blocked"], -r["warned"], -r["calls"]))
        return {"activity": {"window": window, "step": step, "buckets": buckets}, "usage": usage[:300]}
