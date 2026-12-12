"""Host-side MCP stdio workload driver: spawn the server command, run a YAML workload."""
from __future__ import annotations

import asyncio
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from .schema import WorkloadResult

CALL_TIMEOUT_S = 20.0
INIT_TIMEOUT_S = 90.0  # includes docker container start


def load_workload(path: str | Path) -> dict[str, Any]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data.get("name") or not isinstance(data.get("calls"), list):
        raise ValueError(f"{path}: workload needs `name` and `calls`")
    for c in data["calls"]:
        if not isinstance(c, dict) or "tool" not in c:
            raise ValueError(f"{path}: every call needs `tool`")
        if "args" in c and not isinstance(c["args"], dict):
            raise ValueError(f"{path}: call args must be a mapping")
    return data


def _text(result: Any) -> str:
    return "\n".join(c.text for c in result.content if getattr(c, "type", "") == "text")


def check_call(spec: dict[str, Any], is_error: bool, text: str) -> tuple[bool, str | None]:
    """Decide ok/error for one finished call. Pure, so it is unit-testable."""
    if is_error:
        return False, text[:300] or "tool returned isError"
    want = spec.get("expect_contains")
    if want is not None and str(want) not in text:
        return False, f"expected substring {want!r} not in result"
    return True, None


def describe_tools(tools: Any) -> list[dict[str, str]]:
    """Per tool: name, description text, sha256 of the description, sha256 + text of the canonical inputSchema.
    Sorted by name; used for the description-diff check (policy `tools:` and trace.meta["tools"])."""
    import hashlib
    import json
    out = []
    for t in tools:
        desc = t.description or ""
        schema = json.dumps(t.inputSchema or {}, sort_keys=True, separators=(",", ":"))
        out.append({"name": t.name, "description": desc,
                    "description_sha256": hashlib.sha256(desc.encode()).hexdigest(),
                    "schema_sha256": hashlib.sha256(schema.encode()).hexdigest(),
                    "schema_text": schema})
    return sorted(out, key=lambda x: x["name"])


async def _run(command: list[str], workload: dict[str, Any], env: dict[str, str] | None,
               call_timeout: float, errlog: Any) -> WorkloadResult:
    result = WorkloadResult(name=workload["name"])
    result.startup_error = None
    params = StdioServerParameters(command=command[0], args=command[1:], env=env)

    def fail_rest(start: int, why: str) -> None:
        for c in workload["calls"][start:]:
            result.calls.append({"tool": c["tool"], "args": c.get("args", {}), "ok": False, "error": why})

    try:
        async with stdio_client(params, errlog=errlog) as (r, w):
            async with ClientSession(r, w) as session:
                try:
                    await asyncio.wait_for(session.initialize(), INIT_TIMEOUT_S)
                    listed = await asyncio.wait_for(session.list_tools(), call_timeout)
                    result.tools = describe_tools(listed.tools)
                except Exception as e:  # server never came up
                    result.startup_error = f"initialize/list_tools failed: {type(e).__name__}: {e}"
                    fail_rest(0, result.startup_error)
                    return result
                for i, c in enumerate(workload["calls"]):
                    entry = {"tool": c["tool"], "args": c.get("args", {})}
                    try:
                        res = await session.call_tool(
                            c["tool"], c.get("args", {}),
                            read_timeout_seconds=timedelta(seconds=call_timeout))
                        ok, err = check_call(c, bool(res.isError), _text(res))
                    except Exception as e:
                        ok, err = False, f"{type(e).__name__}: {e}"
                    entry["ok"] = ok
                    if err:
                        entry["error"] = err
                    result.calls.append(entry)
    except Exception as e:  # transport teardown problems must not lose results
        if not hasattr(result, "tools"):  # died before tools/list answered
            result.startup_error = f"transport error: {type(e).__name__}: {e}"
        if len(result.calls) < len(workload["calls"]):
            fail_rest(len(result.calls), f"transport error: {type(e).__name__}: {e}")
    return result


def run_workload(command: list[str], workload: dict[str, Any] | str | Path,
                 env: dict[str, str] | None = None,
                 call_timeout: float = CALL_TIMEOUT_S,
                 stderr_path: str | Path | None = None) -> WorkloadResult:
    """Spawn `command` (e.g. a `docker run -i ...` line) as an MCP stdio server and drive it.

    The command's stderr goes to `stderr_path` if given (the recorder's trusted strace channel),
    else to this process's stderr.
    """
    import sys
    if not isinstance(workload, dict):
        workload = load_workload(workload)
    if stderr_path is None:
        return asyncio.run(_run(command, workload, env, call_timeout, sys.stderr))
    with open(stderr_path, "w", encoding="utf-8", errors="replace") as f:
        return asyncio.run(_run(command, workload, env, call_timeout, f))
