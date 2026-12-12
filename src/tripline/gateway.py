"""`tripline wrap`: live MCP gateway (TRIP-29). See docs/GATEWAY.md.

The agent starts `tripline wrap -- <server command>` as its MCP server. The gateway starts the real
server and relays newline-delimited JSON-RPC both ways, byte for byte, except that a tools/call the
rules block is answered here and never reaches the server.

Threads: one reads the agent (and alone writes to the server), one reads the server, and the main
thread handles exit and signals. In enforce mode anything that cannot be checked is not forwarded.
"""
from __future__ import annotations

import argparse
import fcntl
import itertools
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Iterator


from .live import Event, Rules, Store, Verdict, redact
from .policy import injection_hint

GRACE_S = 5.0            # server's time to finish after the agent closes its input
KILL_AFTER_S = 2.0       # between SIGTERM and SIGKILL
MAX_CHECKED = 20000      # Rules does not inspect strings from this length on
_COMMAND_KEYS = ("command", "cmd", "script", "shell_command")
_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, None: 4}


def register(sub) -> None:
    """Add subcommands to the CLI."""
    sp = sub.add_parser("wrap", help="live MCP gateway: tripline wrap [options] -- <server command>",
                        usage="tripline wrap [options] -- <server command> [args...]")
    sp.set_defaults(func=_cmd_wrap)
    sp.add_argument("--name", help="server name for events and pinned tools (default: from the command)")
    sp.add_argument("--agent", help="agent name (default: clientInfo from the MCP handshake)")
    sp.add_argument("--model", help="model name; recorded as 'unknown' unless given")
    sp.add_argument("--rules", help="rules YAML")
    sp.add_argument("--workspace", help="writes outside this directory are flagged (default: cwd)")
    sp.add_argument("--db", help="event database (default $TRIPLINE_HOME/live.db)")
    sp.add_argument("--monitor", action="store_true", help="record only, never block")
    sp.add_argument("--allow-changed-tools", action="store_true",
                    help="record changed tool descriptions/schemas but do not block them")
    sp.add_argument("--repin", action="store_true", help="accept the server's current tools as the new pins")
    sp.add_argument("--list-timeout", type=float, default=30.0, metavar="SECONDS",
                    help="wait for the server's tool list when the gateway has to ask for it (default 30)")
    sp.add_argument("--print-config", action="store_true",
                    help="print the agent configuration for this command and exit")
    sp.add_argument("server_cmd", nargs=argparse.REMAINDER, metavar="-- command", help="the real MCP server")


def _cmd_wrap(args: argparse.Namespace) -> int:
    command = args.server_cmd[1:] if args.server_cmd[:1] == ["--"] else args.server_cmd
    if not command:
        raise ValueError("wrap needs a server command: tripline wrap [options] -- <command>")
    name = args.name or server_name(command)
    if args.print_config:
        sys.stdout.write(print_config(args, name, command))
        return 0
    workspace = os.path.abspath(args.workspace) if args.workspace else os.getcwd()
    rules = Rules.load(args.rules, workspace=workspace)
    if args.workspace:
        rules.workspace = [workspace]
        args.workspace = workspace   # absolute, so relative paths in calls resolve against it
    if args.monitor:
        rules.mode = "monitor"
    store = Store(args.db)
    return Gateway(command, name, rules, store, args).run()


# --- configuration ------------------------------------------------------------------------------------

_RUNNERS = {"npx", "uvx", "uv", "bunx", "pipx", "node", "bun", "deno", "python", "python3", "run", "tool", "exec"}
_GENERIC = {"server", "index", "main", "app", "cli", "__main__"}


def server_name(command: list[str]) -> str:
    """A stable name without the version, so an upgraded server is compared with the old pins."""
    words = [w for w in command if not w.startswith("-")]
    while len(words) > 1 and os.path.basename(words[0]) in _RUNNERS:
        words = words[1:]
    word = re.sub(r"(?<=.)(==|@)[^/@=]*$", "", words[0] if words else command[0])
    path = Path(word)
    stem = path.stem if path.suffix in (".py", ".js", ".mjs", ".ts", ".sh") else path.name
    if stem in _GENERIC and path.parent.name:
        stem = f"{Path(os.path.abspath(path)).parent.name}-{stem}"
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", stem).strip("-") or "mcp-server"


def print_config(args: argparse.Namespace, name: str, command: list[str]) -> str:
    exe = shutil.which(sys.argv[0]) if Path(sys.argv[0]).name == "tripline" else shutil.which("tripline")
    launch = [os.path.abspath(exe)] if exe else [sys.executable, "-m", "tripline.cli"]
    opts = ["--name", name]
    for flag, value in (("--rules", args.rules), ("--workspace", args.workspace), ("--db", args.db)):
        if value:
            opts += [flag, os.path.abspath(value)]
    for flag, value in (("--agent", args.agent), ("--model", args.model)):
        if value:
            opts += [flag, value]
    opts += [f for f, on in (("--monitor", args.monitor), ("--allow-changed-tools", args.allow_changed_tools)) if on]
    full = [*launch, "wrap", *opts, "--", *command]
    key = re.sub(r"[^A-Za-z0-9_-]+", "-", name)
    config = {"mcpServers": {key: {"command": full[0], "args": full[1:]}}}
    return (f"# Cursor (.cursor/mcp.json), Claude Desktop and other mcpServers configs:\n"
            f"{json.dumps(config, indent=2)}\n\n# Claude Code:\n"
            f"claude mcp add {key} -- {shlex.join(full)}\n")


# --- pinned tool descriptions -------------------------------------------------------------------------

class Pins:
    """{server: {tool: {description_sha256, schema_sha256}}} in a JSON file, trust on first use.

    Only the server's first tool list (all its pages) is pinned without review: `first_listing`
    says whether the page being checked belongs to it. Those pins are held in memory and written
    once, when the listing's last page arrives (`commit_first_listing`), so an interrupted first
    listing leaves the server unpinned. Anything seen afterwards is treated as changed, exactly
    as in a later session.
    """

    def __init__(self, path: Path, server: str, repin: bool):
        self.path, self.server, self.repin = path, server, repin
        self.first_use: bool | None = None   # True in the first session, until the first list completes
        self.pending: dict[str, dict[str, str]] = {}   # first-listing tools not yet persisted

    def _lock(self):
        lock = open(self.path.with_suffix(".lock"), "w")
        fcntl.flock(lock, fcntl.LOCK_EX)
        return lock

    def _read(self) -> dict[str, Any]:
        return json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}

    def _write(self, data: dict[str, Any]) -> None:
        tmp = self.path.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def check(self, tools: list[dict[str, str]], first_listing: bool = False) -> list[tuple[dict[str, str], list[str]]]:
        """Pin what is allowed to be pinned; return (tool, changed parts) for tools that differ."""
        with self._lock():
            data = self._read()
            if self.first_use is None:
                self.first_use = self.server not in data
            pinned = data.setdefault(self.server, {})
            changed = []
            for t in tools:
                now = {k: t[k] for k in ("description_sha256", "schema_sha256")}
                old = pinned.get(t["name"]) or self.pending.get(t["name"])
                if self.repin:
                    pinned[t["name"]] = old = now
                elif old is None and first_listing and self.first_use:
                    self.pending[t["name"]] = old = now   # persisted only when the listing completes
                if old is None:
                    changed.append((t, ["added"]))
                elif old != now:
                    changed.append((t, [k.split("_")[0] for k in now if old[k] != now[k]]))
            # never persist a still-incomplete first listing, nor an empty entry from an untrusted page
            # seen before the first one (that would end first use for the next session)
            if self.repin or (not self.pending and (first_listing or not self.first_use)):
                self._write(data)
        return changed

    def commit_first_listing(self) -> None:
        """The first tool list's last page arrived: persist its pins and end first-use trust."""
        with self._lock():
            if self.pending:
                data = self._read()
                data.setdefault(self.server, {}).update(self.pending)
                self.pending = {}
                self._write(data)
            self.first_use = False


# --- wire ---------------------------------------------------------------------------------------------

def _lines(fd: int) -> Iterator[bytes]:
    """Newline-terminated lines from a raw descriptor, any length."""
    parts: list[bytes] = []
    while True:
        try:
            chunk = os.read(fd, 1 << 16)
        except OSError:
            break
        if not chunk:
            break
        *done, rest = chunk.split(b"\n")
        for piece in done:
            parts.append(piece)
            yield b"".join(parts) + b"\n"
            parts = []
        parts.append(rest)
    if tail := b"".join(parts):
        yield tail + b"\n"


def _strip_cr(line: bytes) -> bytes:
    """Some readers also split lines on a bare CR, which would reveal a message we never saw.
    Outside strings CR is only whitespace in JSON, so replacing it changes nothing."""
    body = line.rstrip(b"\r\n")
    return body.replace(b"\r", b" ") + line[len(body):] if b"\r" in body else line


def _write(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def _dump(msg: Any) -> bytes:
    return json.dumps(msg, separators=(",", ":")).encode() + b"\n"


def _error_reply(rid: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def _key(rid: Any) -> str:
    return json.dumps(rid)


def _parse(line: bytes) -> tuple[Any, bool]:
    """(message, has duplicate keys). Raises on anything that is not UTF-8 JSON."""
    duplicates = []

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out = dict(items)
        if len(out) != len(items):
            duplicates.append(True)
        return out

    msg = json.loads(line.decode("utf-8"), object_pairs_hook=pairs)
    return msg, bool(duplicates)


def _unchecked_command(value: Any, key: str = "", depth: int = 0) -> bool:
    """A command Rules would skip: too long, or nested deeper than it looks."""
    if isinstance(value, str):
        return key in _COMMAND_KEYS and (len(value) >= MAX_CHECKED or depth > 8)
    if isinstance(value, dict):
        return any(_unchecked_command(v, str(k), depth + 1) for k, v in value.items())
    if isinstance(value, list):
        return any(_unchecked_command(v, key, depth + 1) for v in value)
    return False


def _schema_errors(schema: Any, args: Any) -> list[str]:
    import jsonschema   # slow to import (about 250 ms): only the gateway needs it, not every hook call
    from referencing import Registry

    try:
        cls = jsonschema.validators.validator_for(schema)
        # an empty registry: a server's $ref must not make the gateway fetch anything
        errors = cls(schema, registry=Registry()).iter_errors(args)
        return [e.message[:200] for e in itertools.islice(errors, 3)]
    except Exception:  # a schema we cannot use is the server's problem, not a reason to warn
        return []


class Gateway:
    def __init__(self, command: list[str], name: str, rules: Rules, store: Store, args: argparse.Namespace):
        self.command, self.name, self.rules, self.store = command, name, rules, store
        self.enforce = rules.mode == "enforce"
        self.workspace = os.path.abspath(args.workspace) if getattr(args, "workspace", None) else os.getcwd()
        self.allow_changed, self.list_timeout = args.allow_changed_tools, args.list_timeout
        self.agent, self.model = args.agent or "unknown", args.model or "unknown"
        self.agent_fixed = bool(args.agent)
        self.meta: dict[str, Any] = {}   # latest request _meta, repeated on our own requests
        self.session = uuid.uuid4().hex
        self.pins = Pins(store.path.parent / "pins.json", name, args.repin)

        self.lock = threading.Lock()          # pending, started
        self.out_lock = threading.Lock()      # one whole message at a time to the agent
        self.pending: dict[str, tuple[Any, str, str]] = {}   # id key -> (id, method, tool)
        self.started = False
        self.blocked = 0

        self.listed: dict[str, Any] = {}      # tool name -> inputSchema
        self.changed: dict[str, str] = {}     # tool name -> what differs from the pin
        self.reported: set[tuple[str, str, str]] = set()
        self.pin_error = ""
        self.stale = False
        self.first_seq: dict[str, Any] | None = None   # the first tools/list sequence; its pages are trusted
        self.cur_agent_seq: dict[str, Any] | None = None   # the agent's current listing sequence
        self.own_seq: dict[str, Any] | None = None         # the gateway's current ask_tools sequence
        self.listing_reqs: dict[str, dict[str, Any]] = {}   # request id key -> sequence
        self.own_id = f"tripline-{uuid.uuid4().hex}"
        self.own_listing: list[Any] = []      # reply to the gateway's own tools/list
        self.own_reply = threading.Event()
        self.own_answered = False              # the outstanding own tools/list already got its reply

        self.done = threading.Event()         # something happened the main thread must look at
        self.agent_eof_at = 0.0
        self.server_eof = False
        self.signal = 0

    # --- recording ----------------------------------------------------------------------------------

    def add(self, kind: str, **fields: Any) -> None:
        self._start()
        self.store.add(Event(self.session, "gateway", kind, agent=self.agent, model=self.model,
                             server=self.name, **fields))

    def note(self, kind: str, **fields: Any) -> None:
        """Record something that gates nothing: a logging failure must not stop the relay."""
        try:
            self.add(kind, **fields)
        except Exception as e:
            self.warn(f"cannot record {kind}: {type(e).__name__}: {e}")

    def _start(self, detail: dict[str, Any] | None = None) -> None:
        with self.lock:
            if self.started:
                return
            self.store.add(Event(self.session, "gateway", "session_start", agent=self.agent, model=self.model,
                                 server=self.name, summary=f"{self.agent} connected to {self.name}",
                                 detail={"command": self.command, **(detail or {})}))
            self.started = True

    def warn(self, text: str) -> None:
        try:
            print(f"tripline: {text}", file=sys.stderr, flush=True)
        except OSError:
            pass

    # --- output -------------------------------------------------------------------------------------

    def to_agent(self, data: bytes) -> None:
        try:
            with self.out_lock:
                _write(self.out_fd, data)
        except OSError:  # the agent is gone
            self.agent_eof_at = self.agent_eof_at or time.monotonic()
            self.done.set()

    def to_server(self, data: bytes) -> None:
        try:
            _write(self.child.stdin.fileno(), data)
        except (OSError, ValueError):  # server gone; the main thread answers what is pending
            self.done.set()

    # --- agent -> server ------------------------------------------------------------------------------

    def read_agent(self) -> None:
        try:
            for line in _lines(0):
                self.from_agent(line)
        finally:
            self.agent_eof_at = self.agent_eof_at or time.monotonic()  # before the server can react
            try:
                self.child.stdin.close()
            except OSError:
                pass
            self.done.set()

    def from_agent(self, line: bytes) -> None:
        if not line.strip():
            return self.to_server(line)
        line = _strip_cr(line)
        try:
            msg, duplicates = _parse(line)
        except Exception as e:
            return self.unreadable(line, None, -32700, f"not valid JSON ({type(e).__name__})")
        if duplicates:
            rid = msg.get("id") if isinstance(msg, dict) else None
            return self.unreadable(line, rid, -32600, "JSON with duplicate keys is ambiguous")
        batch = isinstance(msg, list)
        keep, replies = [], []
        for item in msg if batch else [msg]:
            forward, reply = self.check_message(item)
            if forward:
                keep.append(item)
            if reply:
                replies.append(reply)
        if replies:
            self.to_agent(_dump(replies if batch else replies[0]))
        if not batch and keep or batch and len(keep) == len(msg):
            self.to_server(line)
        elif keep:
            self.to_server(_dump(keep))

    def unreadable(self, line: bytes, rid: Any, code: int, why: str) -> None:
        self.note("error", summary=f"unreadable message from the agent: {why}",
                  detail={"bytes": len(line)}, decision="block" if self.enforce else "warn",
                  severity="medium", rule="unreadable-message")
        if not self.enforce:
            return self.to_server(line)
        self.to_agent(_dump(_error_reply(rid, code, f"Tripline did not forward this message: {why}")))

    def check_message(self, msg: Any) -> tuple[bool, dict[str, Any] | None]:
        """(forward it?, answer to send the agent instead)."""
        if not isinstance(msg, dict) or not isinstance(msg.get("method"), str):
            return True, None  # a reply to a server request, or not ours to judge
        method, rid = msg["method"], msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        tool = ""
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        info = meta.get("io.modelcontextprotocol/clientInfo")
        if isinstance(info, dict):   # MCP 2026-07-28: no initialize, every request says who is asking
            self.meta = meta
            self.initialize({"clientInfo": info,
                             "protocolVersion": meta.get("io.modelcontextprotocol/protocolVersion", "")})
        if method == "tools/call":
            tool = str(params.get("name", ""))
            try:
                verdict = self.check_call(tool, params.get("name"), params.get("arguments"), rid)
            except Exception as e:
                self.warn(f"cannot check or record a call to {tool!r}: {type(e).__name__}: {e}")
                verdict = Verdict("block" if self.enforce else "warn", "gateway-error", "high",
                                  f"Tripline could not check or record the call ({type(e).__name__})")
            if verdict.decision == "block":
                self.blocked += 1
                if rid is None:
                    return False, None
                text = (f"Tripline blocked this call. Rule: {verdict.rule}. Reason: {verdict.reason}. "
                        "It was not sent to the server.")
                return False, {"jsonrpc": "2.0", "id": rid,
                               "result": {"content": [{"type": "text", "text": text}], "isError": True}}
        elif method == "initialize":
            self.initialize(params)
        elif method == "tools/list":
            if params.get("cursor") and self.cur_agent_seq is not None:
                seq = self.cur_agent_seq          # a later page of the agent's current listing
            else:
                seq = self.cur_agent_seq = self._new_listing("agent")   # a fresh first page
            if rid is not None:
                self._register_listing_req(rid, seq)
        if rid is not None:
            with self.lock:
                self.pending[_key(rid)] = (rid, method, tool)
        return True, None

    def initialize(self, params: dict[str, Any]) -> None:
        try:
            info = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
            if not self.agent_fixed and info.get("name"):
                self.agent = str(info["name"])
            self._start({"agent_version": str(info.get("version", "")),
                         "protocol_version": str(params.get("protocolVersion", ""))})
        except Exception as e:
            self.warn(f"cannot record session_start: {type(e).__name__}: {e}")

    def check_call(self, tool: str, raw_name: Any, args: Any, rid: Any) -> Verdict:
        args = {} if args is None else args
        if raw_name != tool or tool not in self.listed or self.stale:
            self.ask_tools()
        found = [self.rules.evaluate(tool, args, cwd=self.workspace)]

        def flag(decision: str, rule: str, severity: str, reason: str) -> None:
            if decision == "block" and not self.enforce:
                decision, reason = "warn", reason + " (monitor mode: not blocked)"
            found.append(Verdict(decision, rule, severity, reason))

        if self.pin_error:
            flag("block", "gateway-error", "high", self.pin_error)
        if raw_name != tool or tool not in self.listed:
            flag("block", "unknown-tool", "high", f"the server never listed a tool named {tool!r}")
        elif errors := _schema_errors(self.listed[tool], args):
            flag("warn", "invalid-arguments", "low", "; ".join(errors))
        if tool in self.changed and not self.allow_changed:
            flag("block", "description-changed", "high",
                 f"tool {tool!r} differs from what was pinned ({self.changed[tool]}); "
                 "review it, then run the gateway once with --repin to accept")
        if self.stale:
            flag("block", "gateway-error", "high", "the server's tool list changed and could not be re-read")
        if _unchecked_command(args):
            flag("block", "unchecked-command", "high",
                 f"a command of {MAX_CHECKED}+ characters, or nested too deeply, is not inspected")

        found = [v for v in found if v.decision != "allow"]
        v = min(found, key=lambda v: (v.decision != "block", _RANK.get(v.severity, 4))) if found else Verdict()
        short = json.dumps(redact(args)[0], ensure_ascii=False)
        detail: dict[str, Any] = {"args": args, "id": rid}
        if v.reason:
            detail["reason"] = v.reason
        if found:
            detail["findings"] = [{"rule": f.rule, "decision": f.decision, "reason": f.reason} for f in found]
        self.add("tool_call", tool=tool, summary=f"{tool} {short[:200]}", detail=detail,
                 decision=v.decision, severity=v.severity, rule=v.rule)
        return v

    def _new_listing(self, initiator: str) -> dict[str, Any]:
        """A new tools/list sequence started (the agent's or our own). Only the first is trusted."""
        seq = {"initiator": initiator, "open": True, "cursors": set()}
        if self.first_seq is None:
            self.first_seq = seq
        return seq

    def _register_listing_req(self, rid: Any, seq: dict[str, Any]) -> None:
        self.listing_reqs[_key(rid)] = seq
        if isinstance(rid, (int, float)) and not isinstance(rid, bool):
            # clients match numeric ids loosely: 2.0 answers a request for 2 ("2" is a different id)
            self.listing_reqs[_key(float(rid))] = seq
            if float(rid).is_integer():
                self.listing_reqs[_key(int(rid))] = seq

    def _reply_seq(self, rid: Any) -> dict[str, Any] | None:
        """The listing a reply answers, or None when it matches no outstanding tools/list request:
        a duplicate reply, another method's id, or an id of a different type ("1" is not 1)."""
        seq = self.listing_reqs.pop(_key(rid), None)
        if seq is not None and isinstance(rid, (int, float)) and not isinstance(rid, bool):
            f = float(rid)   # answering consumes every numeric spelling of the id
            self.listing_reqs.pop(_key(f), None)
            if f.is_integer():
                self.listing_reqs.pop(_key(int(f)), None)
        return seq

    def ask_tools(self) -> None:
        """Get the server's full tool list ourselves (the agent has not, or it changed)."""
        seq = self.own_seq = self._new_listing("own")
        cursor, seen = None, set()
        deadline = time.monotonic() + self.list_timeout
        try:
            while not self.server_eof:
                self.own_reply.clear()
                self.own_listing.clear()
                self.own_answered = False
                self.to_server(_dump({"jsonrpc": "2.0", "id": self.own_id, "method": "tools/list",
                                      "params": {**({"cursor": cursor} if cursor else {}),
                                                 **({"_meta": self.meta} if self.meta else {})}}))
                if not self.own_reply.wait(max(0.0, deadline - time.monotonic())):
                    return self.warn("the server did not answer tools/list")
                if not self.own_listing:
                    return
                cursor = self.own_listing[0].get("nextCursor")
                if not isinstance(cursor, str) or cursor in seen:
                    self.stale = False
                    return
                seen.add(cursor)
        finally:
            seq["open"] = False   # a listing that never finished trusts nothing more

    # --- server -> agent ------------------------------------------------------------------------------

    def read_server(self) -> None:
        try:
            for line in _lines(self.child.stdout.fileno()):
                self.from_server(line)
        finally:
            self.server_eof = True
            self.own_reply.set()
            self.done.set()

    def from_server(self, line: bytes) -> None:
        if not line.strip():
            return
        line = _strip_cr(line)
        try:
            msg = json.loads(line)
            if not isinstance(msg, (dict, list)):
                raise ValueError("not an object")
        except Exception:
            # stdout is for protocol only; keep the text where a person can see it
            try:
                _write(2, b"tripline: server wrote non-protocol output: " + line[:2000])
            except OSError:
                pass
            return
        if isinstance(msg, dict) and msg.get("id") == self.own_id and "method" not in msg:
            try:
                # only the first reply to our outstanding request is a page; a duplicate is not
                if isinstance(msg.get("result"), dict) and not self.own_answered \
                        and (self.own_seq is None or self.own_seq["open"]):
                    self.own_answered = True
                    self.see_tools(msg["result"], self.own_seq)
                    self.own_listing.append(msg["result"])
            finally:
                self.own_reply.set()
            return
        for item in msg if isinstance(msg, list) else [msg]:
            try:
                self.check_reply(item)
            except Exception as e:
                self.warn(f"cannot record a server message: {type(e).__name__}: {e}")
        self.to_agent(line)

    def check_reply(self, msg: Any) -> None:
        if not isinstance(msg, dict):
            return
        if "method" in msg:
            if msg["method"] == "notifications/tools/list_changed":
                self.stale = True
            return
        result = msg.get("result")
        # a listing is a page only of the request it answers. Anything else (an unmatched id, a
        # duplicate reply, another method's id, an id of a different type) is still compared with the
        # pins, because some clients match ids loosely, but it is never trusted
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            self.see_tools(result, self._reply_seq(msg.get("id")))
        with self.lock:
            entry = self.pending.pop(_key(msg.get("id")), None)
        if entry is None:
            return
        rid, method, tool = entry
        if "error" in msg:
            error = msg["error"]
            message = error.get("message", "") if isinstance(error, dict) else error
            self.note("error", tool=tool, summary=f"{method} failed: {str(message)[:200]}",
                      detail={"method": method, "id": rid, "error": error})
            return
        if method == "tools/call":
            hits = redact(result)[1]
            failed = isinstance(result, dict) and bool(result.get("isError"))
            extra: dict[str, Any] = {}
            if hits:
                extra = {"decision": "warn", "severity": "high", "rule": "secret-in-result"}
            summary = f"{tool} {'failed' if failed else 'returned'}"
            if hits:
                summary += f"; result contains what looks like a secret ({', '.join(hits)})"
            self.note("tool_result", tool=tool, summary=summary,
                      detail={"id": rid, "is_error": failed, "result": result}, **extra)

    def see_tools(self, result: dict[str, Any], seq: dict[str, Any] | None) -> None:
        try:
            raw = result["tools"]
            schemas = {t["name"]: t.get("inputSchema") or {} for t in raw}
            tools = []
            for t in raw:  # one at a time, so a name listed twice is checked twice
                from .workload import describe_tools   # pulls in the MCP SDK, too slow for hook calls
                tools += describe_tools([SimpleNamespace(name=t["name"], description=t.get("description"),
                                                         inputSchema=t.get("inputSchema"))])
            if seq is not None:
                self.listed.update(schemas)
            nc = result.get("nextCursor")
            has_more = isinstance(nc, str) and bool(nc)
            repeated = has_more and seq is not None and nc in seq["cursors"]
            # only pages of the still-open first listing are trusted on first use
            first = seq is not None and seq is self.first_seq and seq["open"] and not repeated
            differs = self.pins.check(tools, first_listing=first)
            if seq is not None:
                if has_more:
                    seq["cursors"].add(nc)
                if not has_more or repeated:
                    seq["open"] = False
                    if not has_more and seq is self.first_seq:
                        self.pins.commit_first_listing()   # last page: persist the first listing once
            for name in schemas if seq is not None else ():   # an untrusted page cannot clear a finding
                self.changed.pop(name, None)
            for t, parts in differs:
                self.changed[t["name"]] = ", ".join(parts)
            self.pin_error = ""
        except Exception as e:
            self.pin_error = f"Tripline could not check the server's tool list ({type(e).__name__})"
            self.warn(f"{self.pin_error}: {e}")
            self.note("error", summary=self.pin_error, severity="high", rule="gateway-error",
                      decision="block" if self.enforce else "warn")
            return
        for t, parts in differs:
            self.report_change(t, parts)
        self.note("tools_list", summary=f"{len(tools)} tools listed",
                  detail={"tools": [t["name"] for t in tools]})

    def report_change(self, tool: dict[str, str], parts: list[str]) -> None:
        mark = (tool["name"], tool["description_sha256"], tool["schema_sha256"])
        if mark in self.reported:
            return
        self.reported.add(mark)
        hint = injection_hint(tool["description"], tool["schema_text"])
        block = self.enforce and not self.allow_changed
        what = "added since first use" if parts == ["added"] else f"changed: {', '.join(parts)}"
        self.note("description_changed", tool=tool["name"], rule="description-changed",
                  summary=f"tool {tool['name']} {what}" + (f"; {hint}" if hint else ""),
                  detail={"changed": parts, "description": tool["description"],
                          "schema": tool["schema_text"], "injection_hint": hint},
                  decision="block" if block else "warn", severity="high" if hint else "medium")

    # --- lifecycle ------------------------------------------------------------------------------------

    def run(self) -> int:
        # keep the real stdout for protocol; anything else that prints goes to stderr
        self.out_fd = os.dup(1)
        os.dup2(2, 1)
        previous: dict[int, Callable] = {}

        def stop(signum: int, _frame: Any) -> None:
            self.signal = signum
            self.done.set()

        try:
            for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                previous[signum] = signal.signal(signum, stop)
            # its own process group, so wrappers such as npx and their children can be killed together
            self.child = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                          bufsize=0, start_new_session=True)
            server = threading.Thread(target=self.read_server, daemon=True)
            server.start()
            threading.Thread(target=self.read_agent, daemon=True).start()
            reason = self.wait()
            return self.finish(reason, server)
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)
            os.dup2(self.out_fd, 1)
            os.close(self.out_fd)

    def wait(self) -> str:
        exited_at = 0.0
        while True:
            self.done.wait(0.1)
            self.done.clear()
            if self.signal:
                return "signal"
            if self.child.poll() is not None:
                exited_at = exited_at or time.monotonic()
                # a grandchild can hold the pipe open, so do not wait for EOF forever
                if self.server_eof or time.monotonic() - exited_at > 1:
                    return "agent-closed" if self.agent_eof_at else "server-exited"
            if self.agent_eof_at and time.monotonic() - self.agent_eof_at > GRACE_S:
                return "agent-closed"

    def finish(self, reason: str, server: threading.Thread) -> int:
        code = self.child.poll()
        self.kill_group()
        server.join(timeout=1)  # relay whatever the server still managed to say
        with self.lock:
            unanswered = list(self.pending.values())
            self.pending.clear()
        for rid, method, tool in unanswered:
            why = {"signal": "Tripline was stopped", "agent-closed": "the agent disconnected"}.get(
                reason, f"the MCP server exited (status {code})")
            if reason != "agent-closed":
                self.to_agent(_dump(_error_reply(rid, -32000, f"{why} before answering")))
            self.note("error", tool=tool, summary=f"{method} got no answer: {why}",
                      detail={"method": method, "id": rid})
        if reason == "server-exited":
            self.note("error", summary=f"the MCP server exited on its own with status {code}",
                      detail={"server_exit_code": code}, severity="medium")
        self.note("session_end", summary=f"session ended: {reason}",
                  detail={"reason": reason, "server_exit_code": self.child.poll(), "blocked": self.blocked})
        return {"signal": 130, "server-exited": 1}.get(reason, 0)

    def kill_group(self) -> None:
        def alive(signum: int) -> bool:
            self.child.poll()  # reap, or a zombie keeps the group "alive"
            try:
                os.killpg(self.child.pid, signum)
                return True
            except (ProcessLookupError, PermissionError):
                return False

        if alive(signal.SIGTERM):
            deadline = time.monotonic() + KILL_AFTER_S
            while alive(0) and time.monotonic() < deadline:
                time.sleep(0.05)
            alive(signal.SIGKILL)
        self.child.wait()
