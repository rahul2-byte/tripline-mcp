"""Shared layer for live supervision: event store, redaction and rules.

Used by `tripline wrap` (MCP gateway), `tripline hook` (coding-agent hooks) and `tripline ui`.
"""
from .redact import redact
from .rules import Rules, Verdict
from .store import Event, Store, default_db_path

__all__ = ["Event", "Rules", "Store", "Verdict", "default_db_path", "redact"]
