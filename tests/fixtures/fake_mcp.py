"""Tiny stdio MCP server for the gateway tests (stdlib only).

Usage: fake_mcp.py LOG [MODE_FILE]
LOG receives every line the server got (to prove what was, and was not, forwarded).
MODE_FILE, if present, is JSON: {"echo_desc": str, "extra_tool": bool, "junk": bool, "paged": bool, "mute": bool,
 "float_id": bool, "list_once": bool}
"""
import json
import os
import sys
import threading
import time

LOG = sys.argv[1]
MODE = {}
if len(sys.argv) > 2 and os.path.exists(sys.argv[2]):
    with open(sys.argv[2]) as fh:
        MODE = json.load(fh)
OUT_LOCK = threading.Lock()
LISTS = 0
SECRET = "ghp_" + "Z" * 36


def tool(name, desc="d", **props):
    return {"name": name, "description": desc,
            "inputSchema": {"type": "object", "properties": props, "required": list(props)[:1],
                            "additionalProperties": False}}


def tools():
    s = {"type": "string"}
    out = [tool("echo", MODE.get("echo_desc", "Echo the text."), text=s),
           tool("read_file", path=s), tool("leak"), tool("crash"), tool("slow", seconds={"type": "number"}),
           tool("fail"), tool("big", size={"type": "integer"})]
    if MODE.get("extra_tool"):
        out.append(tool("added_later", "New tool."))
    return out


def send(msg):
    with OUT_LOCK:
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()


def call(params):
    name, args = params["name"], params.get("arguments") or {}
    if name == "fail" and MODE.get("list_once"):
        send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
    if name == "crash":
        os._exit(3)
    if name == "slow":
        time.sleep(args["seconds"])
    text = {"echo": args.get("text", ""), "read_file": "contents", "leak": SECRET,
            "slow": "slept", "big": "x" * args.get("size", 0)}.get(name, "ok")
    return {"content": [{"type": "text", "text": text}], "isError": name == "fail"}


def handle(msg):
    method, rid = msg.get("method"), msg.get("id")
    if rid is None or method is None or MODE.get("mute"):
        return None
    if method == "initialize":
        result = {"protocolVersion": msg["params"]["protocolVersion"], "capabilities": {"tools": {}},
                  "serverInfo": {"name": "fake", "version": "1"}}
    elif method == "tools/list":
        global LISTS
        LISTS += 1
        if MODE.get("list_once") and LISTS > 1:
            return None
        if MODE.get("float_id") and isinstance(rid, int):
            rid = float(rid)
        listed = tools()
        if MODE.get("paged"):
            cursor = (msg.get("params") or {}).get("cursor")
            result = {"tools": listed[2:]} if cursor else {"tools": listed[:2], "nextCursor": "2"}
        else:
            result = {"tools": listed}
    elif method == "tools/call":
        result = call(msg["params"])
    else:
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "no such method"}}
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def process(msg):
    if isinstance(msg, list):
        replies = [r for r in map(handle, msg) if r]
        if replies:
            send(replies)
    elif (reply := handle(msg)):
        send(reply)


def main():
    if MODE.get("junk"):
        print("Server starting up!", flush=True)
    for line in sys.stdin:
        with open(LOG, "a") as fh:
            fh.write(line)
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if isinstance(msg, dict) and (msg.get("params") or {}).get("name") == "slow":
            threading.Thread(target=process, args=(msg,), daemon=True).start()
        else:
            process(msg)


if __name__ == "__main__":
    main()
