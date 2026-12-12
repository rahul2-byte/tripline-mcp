"""Local SQLite event log. One table; sessions and statistics are queries over it.

Every write goes through `Store.add`, which redacts, so no producer can forget to.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .redact import redact

SOURCES = ("gateway", "hook", "claim")
KINDS = ("session_start", "session_end", "tools_list", "tool_call", "tool_result",
         "description_changed", "claim", "error")
DECISIONS = ("allow", "warn", "block", "info")
SEVERITIES = ("critical", "high", "medium", "low")


def default_db_path() -> Path:
    """$TRIPLINE_HOME/live.db, else ~/.local/state/tripline/live.db."""
    home = os.environ.get("TRIPLINE_HOME")
    return (Path(home) if home else Path.home() / ".local" / "state" / "tripline") / "live.db"


@dataclass
class Event:
    session: str
    source: str                       # one of SOURCES
    kind: str                         # one of KINDS
    agent: str = "unknown"            # e.g. "claude-code", "cursor"
    model: str = "unknown"            # only when the source really knows it
    server: str = ""                  # MCP server name; "" for an agent's own tools
    tool: str = ""
    summary: str = ""                 # one human-readable line
    detail: dict[str, Any] = field(default_factory=dict)   # JSON-serialisable
    decision: str = "info"            # one of DECISIONS
    severity: str | None = None       # one of SEVERITIES, or None
    rule: str = ""                    # which rule decided
    ts: float = 0.0                   # unix seconds; filled on add
    id: int = 0                       # filled on add

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_COLUMNS = ("ts", "session", "source", "kind", "agent", "model", "server", "tool",
            "summary", "detail", "decision", "severity", "rule")
_FILTERS = ("session", "source", "kind", "agent", "model", "server", "decision", "severity")


class Store:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
        with self._db() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, session TEXT NOT NULL,
                source TEXT NOT NULL, kind TEXT NOT NULL, agent TEXT NOT NULL, model TEXT NOT NULL,
                server TEXT NOT NULL, tool TEXT NOT NULL, summary TEXT NOT NULL, detail TEXT NOT NULL,
                decision TEXT NOT NULL, severity TEXT, rule TEXT NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS events_session ON events (session, id)")

    def _db(self) -> "_Conn":
        return _Conn(self.path)

    def add(self, e: Event) -> Event:
        """Validate, redact and append; returns the stored event (with id and ts)."""
        for value, allowed, name in ((e.source, SOURCES, "source"), (e.kind, KINDS, "kind"),
                                     (e.decision, DECISIONS, "decision")):
            if value not in allowed:
                raise ValueError(f"unknown {name}: {value!r}")
        if e.severity is not None and e.severity not in SEVERITIES:
            raise ValueError(f"unknown severity: {e.severity!r}")
        clean, hits = redact({"summary": e.summary, "detail": e.detail, "tool": e.tool})
        e.summary, e.detail, e.tool = clean["summary"], clean["detail"], clean["tool"]
        if hits:
            e.detail["redacted"] = hits
        e.ts = e.ts or time.time()
        row = [getattr(e, c) if c != "detail" else json.dumps(e.detail, default=str) for c in _COLUMNS]
        with self._db() as db:
            cur = db.execute(f"INSERT INTO events ({','.join(_COLUMNS)}) VALUES ({','.join('?' * len(row))})", row)
            e.id = cur.lastrowid
        return e

    def events(self, *, after: int = 0, limit: int = 200, newest: bool = False, **filters: str) -> list[Event]:
        """Events with id > `after`, oldest first. `newest=True` takes the last `limit` of them.
        Filters are exact matches on the columns in _FILTERS; empty values are ignored."""
        where, args = ["id > ?"], [after]
        for k, v in filters.items():
            if k not in _FILTERS:
                raise ValueError(f"unknown filter: {k!r}")
            if v:
                where.append(f"{k} = ?")
                args.append(v)
        order = "DESC" if newest else "ASC"
        with self._db() as db:
            rows = db.execute(f"SELECT id,{','.join(_COLUMNS)} FROM events WHERE {' AND '.join(where)} "
                              f"ORDER BY id {order} LIMIT ?", [*args, max(1, min(limit, 2000))]).fetchall()
        out = [Event(**{**dict(r), "detail": json.loads(r["detail"])}) for r in rows]
        return out[::-1] if newest else out

    def get(self, event_id: int) -> Event | None:
        found = self.events(after=event_id - 1, limit=1)
        return found[0] if found and found[0].id == event_id else None

    def sessions(self, limit: int = 100) -> list[dict[str, Any]]:
        """Newest first. `agent`/`model` are the latest known (not "unknown") values."""
        with self._db() as db:
            rows = db.execute("""
                SELECT session, MIN(ts) AS started, MAX(ts) AS last, COUNT(*) AS events,
                       SUM(kind='tool_call') AS calls, SUM(decision='block') AS blocked,
                       SUM(decision='warn') AS warned,
                       GROUP_CONCAT(DISTINCT NULLIF(agent,'unknown')) AS agent,
                       GROUP_CONCAT(DISTINCT NULLIF(model,'unknown')) AS model,
                       GROUP_CONCAT(DISTINCT NULLIF(server,'')) AS server
                FROM events GROUP BY session ORDER BY last DESC LIMIT ?""", [limit]).fetchall()
        return [{**dict(r), "agent": r["agent"] or "unknown", "model": r["model"] or "unknown",
                 "server": r["server"] or ""} for r in rows]

    def stats(self, since: float = 0.0) -> dict[str, Any]:
        with self._db() as db:
            def group(col: str) -> list[dict[str, Any]]:
                return [dict(r) for r in db.execute(
                    f"""SELECT {col} AS name, COUNT(*) AS events, SUM(kind='tool_call') AS calls,
                        SUM(decision='block') AS blocked, SUM(decision='warn') AS warned
                        FROM events WHERE ts >= ? GROUP BY {col} ORDER BY events DESC LIMIT 50""", [since])]
            total = dict(db.execute(
                """SELECT COUNT(*) AS events, COALESCE(SUM(kind='tool_call'),0) AS calls,
                   COALESCE(SUM(decision='block'),0) AS blocked, COALESCE(SUM(decision='warn'),0) AS warned,
                   COUNT(DISTINCT session) AS sessions FROM events WHERE ts >= ?""", [since]).fetchone())
            return {"total": total, "agents": group("agent"), "models": group("model"),
                    "servers": group("server"), "rules": [r for r in group("rule") if r["name"]]}


class _Conn:
    """One short-lived connection per operation: safe across processes and threads."""

    def __init__(self, path: Path):
        self.path = path

    def __enter__(self) -> sqlite3.Connection:
        self.db = sqlite3.connect(self.path, timeout=10)
        self.db.row_factory = sqlite3.Row
        return self.db

    def __exit__(self, exc_type, *_: object) -> None:
        try:
            if exc_type is None:
                self.db.commit()
        finally:
            self.db.close()
