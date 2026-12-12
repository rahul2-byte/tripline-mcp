"""`tripline hook`: coding-agent hooks and claim checks.

Exit codes of `hook claude-code` and `hook generic`: 0 allow (or nothing to decide), 2 block,
with one line on stderr. See docs/HOOKS.md for what is and is not caught.
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shlex
from dataclasses import replace
import shutil
import sys
import time
from pathlib import Path
from typing import Any

from .claims import check
from .live import Event, Rules, Store, Verdict, redact
from .live.rules import _decoded

AGENT = "claude-code"
EVENTS = ("PreToolUse", "PostToolUse", "PostToolUseFailure", "SessionStart", "SessionEnd", "Stop")
_TOOL_EVENTS = ("PreToolUse", "PostToolUse", "PostToolUseFailure")
_OURS = re.compile(r"tripline(\.cli)?['\"]?\s+hook\s+claude-code\b")
_TAIL_BYTES = 512 * 1024
DISABLE = ("to disable the hook, remove it from your agent's settings yourself "
           "(Claude Code: `tripline hook install --uninstall`)")


def register(sub) -> None:
    """Add subcommands to the CLI."""
    hook = sub.add_parser("hook", help="coding-agent hooks: apply rules, record calls, check claims")
    kinds = hook.add_subparsers(dest="hook", required=True)
    for name, func, help_ in (("claude-code", _cmd_claude_code, "handle one Claude Code hook event (JSON on stdin)"),
                              ("generic", _cmd_generic, "check one tool call of any agent (JSON on stdin)")):
        sp = kinds.add_parser(name, help=help_)
        sp.add_argument("--rules", help="rules YAML (full authority, like the user file; default: "
                                        "the user file plus <project>/.tripline/rules.yaml, tighten-only)")
        sp.set_defaults(func=func)
    sp = kinds.add_parser("install", help="add the Claude Code hooks to a settings.json")
    where = sp.add_mutually_exclusive_group()
    where.add_argument("--project", help="project directory (default: the current one)")
    where.add_argument("--user", action="store_true", help="install into ~/.claude/settings.json")
    sp.add_argument("--dry-run", action="store_true", help="print the diff and change nothing")
    sp.add_argument("--uninstall", action="store_true", help="remove the Tripline hooks")
    sp.set_defaults(func=_cmd_install)


# --- self-protection lives in live.guard and runs inside Rules.evaluate, so `tripline wrap`
# --- gets it too; see live/rules.py. -------------------------------------------------


def _quoted_commands(args: dict[str, Any]) -> dict[str, Any]:
    """A command split into words is quoted back into one line, so `bash -c` keeps its script whole."""
    out = dict(args)
    extra = args.get("args") if isinstance(args.get("args"), list) else []
    for key in ("command", "cmd", "script", "shell_command"):
        command = args.get(key)
        if isinstance(command, list):
            out[key] = shlex.join(str(w) for w in [*command, *extra])
        elif isinstance(command, str) and extra:
            out[key] = f"{command} {shlex.join(str(w) for w in extra)}"
    return out


# --- shared -----------------------------------------------------------------

def _load_rules(option: str | None, project: str) -> Rules:
    """Built-in defaults, then the user file, then --rules (full authority), then the project
    file, which may only tighten."""
    return Rules.load_report(option, workspace=project, project=project)[0]


def _evaluate(rules: Rules, tool: str, args: Any, cwd: str) -> Verdict:
    args = _decoded(args)
    args = args if isinstance(args, dict) else {"value": args}
    if tool.startswith("mcp__"):   # paths belong to the MCP server's filesystem, not this project
        rules = replace(rules, outside_workspace="off")
    return rules.evaluate(tool, _quoted_commands(args), cwd=cwd)


def _describe(tool: str, args: Any) -> str:
    if isinstance(args, dict):
        for key in ("command", "file_path", "path", "url", "pattern", "notebook_path"):
            if args.get(key):
                text = redact(str(args[key]))[0]
                return f"{tool}: {' '.join(text.split())[:160]}"
    return tool


def _record_call(event: Event, verdict: Verdict) -> str:
    """Store the decided call. Returns the line to print when it is blocked."""
    event.decision, event.rule, event.severity = verdict.decision, verdict.rule, verdict.severity
    if verdict.reason:
        event.detail["reason"] = verdict.reason
    line = " ".join(redact(f"tripline blocked {event.tool}: {verdict.reason} [{verdict.rule}]")[0].split())
    try:
        Store().add(event)
    except Exception:
        if verdict.decision != "block":
            raise
        line += " (not recorded)"
    return line


def _fail_closed(error: Exception, mode: str) -> int:
    detail = " ".join(redact(f"{type(error).__name__}: {error}")[0].split())[:300]
    if mode == "monitor":
        print(f"tripline: hook error, call not checked: {detail}", file=sys.stderr)
        return 0
    print(f"tripline blocked this call because the hook failed ({detail}); {DISABLE}", file=sys.stderr)
    return 2


def _read_payload(raw: str) -> dict[str, Any]:
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("hook input must be a JSON object")
    return data


# --- claude code ------------------------------------------------------------

def _transcript(path: Any) -> tuple[str, str]:
    """(model, text) of the latest main-thread assistant message near the end of the transcript."""
    model, text = "", ""
    try:
        with open(path, "rb") as f:
            size = f.seek(0, os.SEEK_END)
            f.seek(max(0, size - _TAIL_BYTES))
            lines = f.read().split(b"\n")
    except (OSError, TypeError):
        return "unknown", ""
    for line in reversed(lines):
        try:
            row = json.loads(line)
            if row.get("type") != "assistant" or row.get("isSidechain"):
                continue
            message = row["message"]
            name = message.get("model")
            if isinstance(name, str) and name and not name.startswith("<"):
                model = model or name
            content = message.get("content")
            if not text and isinstance(content, list):
                text = "\n".join(c["text"] for c in content if isinstance(c, dict) and c.get("type") == "text")
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        if model and text:
            break
    return model or "unknown", text


def _succeeded(tool: str, response: Any) -> bool:
    if isinstance(response, dict):
        if response.get("interrupted") or response.get("is_error") or response.get("isError") \
                or response.get("success") is False:
            return False
        return response.get("exit_code", response.get("exitCode", 0)) in (0, None)
    if isinstance(response, str):   # Bash returns an object; a bare string is its error text
        return tool != "Bash" and not response.startswith(("Error", "<tool_use_error>"))
    return True


def _output(response: Any) -> str:
    if isinstance(response, dict):
        response = "\n".join(str(response[k]) for k in ("stdout", "stderr", "error") if response.get(k))
    return redact(str(response or ""))[0][-2000:]


def _cmd_claude_code(args: argparse.Namespace) -> int:
    raw = ""
    name = ""
    mode = "enforce"
    try:
        raw = sys.stdin.read()
        data = _read_payload(raw)
        name = str(data.get("hook_event_name") or "")
        if name not in EVENTS:
            return 0
        cwd = str(data.get("cwd") or os.getcwd())
        project = os.environ.get("CLAUDE_PROJECT_DIR") or cwd
        session = str(data.get("session_id") or "unknown")
        model, text = _transcript(data.get("transcript_path"))
        if model == "unknown" and isinstance(data.get("model"), str):
            model = data["model"]

        def event(kind: str, **kw: Any) -> Event:
            return Event(session, kw.pop("source", "hook"), kind, agent=AGENT, model=model, **kw)

        if name in _TOOL_EVENTS:
            tool = str(data.get("tool_name") or "")
            tool_input = data.get("tool_input") or {}
            detail = {"args": tool_input, "cwd": cwd, "tool_use_id": data.get("tool_use_id")}
        if name == "PreToolUse":
            if not tool:
                raise ValueError("PreToolUse input has no tool_name")
            rules = _load_rules(args.rules, project)
            mode = rules.mode
            verdict = _evaluate(rules, tool, tool_input, cwd)
            line = _record_call(event("tool_call", tool=tool, summary=_describe(tool, tool_input),
                                      detail=detail), verdict)
            if verdict.decision == "block":
                print(line, file=sys.stderr)
                return 2
        elif name in ("PostToolUse", "PostToolUseFailure"):
            response = data.get("tool_response") if name == "PostToolUse" else data.get("error")
            ok = name == "PostToolUse" and _succeeded(tool, response)
            detail.update(success=ok, output=_output(response))
            if data.get("is_interrupt"):
                detail["interrupted"] = True
            Store().add(event("tool_result", tool=tool, detail=detail,
                              summary=f"{_describe(tool, tool_input)} {'succeeded' if ok else 'failed'}"))
        elif name == "SessionStart":
            Store().add(event("session_start", summary=f"session started ({data.get('source', 'unknown')})",
                              detail={"source": data.get("source"), "cwd": cwd}))
        elif name == "SessionEnd":
            Store().add(event("session_end", summary=f"session ended ({data.get('reason', 'unknown')})",
                              detail={"reason": data.get("reason")}))
        else:
            message = data.get("last_assistant_message")
            count = _check_claims(event, session, message if isinstance(message, str) else text, cwd, project)
            if count:
                print(json.dumps({"systemMessage": f"Tripline: {count} unsupported claim(s) in the last reply; "
                                                   "see `tripline ui`."}))
        return 0
    except Exception as e:
        if name == "PreToolUse" or not name and '"PreToolUse"' in raw:
            return _fail_closed(e, mode)
        print(f"tripline: hook error ({name or 'unreadable input'}): {type(e).__name__}", file=sys.stderr)
        return 0


def _check_claims(event, session: str, message: str, cwd: str, project: str) -> int:
    store = Store()
    first = store.events(session=session, limit=1)
    recent = store.events(session=session, limit=2000, newest=True)
    if len(recent) == 2000 and first and first[0].id < recent[0].id:
        history = recent   # older events were left out: without the start, "never ran" is not claimed
    else:
        history = first + [e for e in recent if first and e.id != first[0].id]
    seen = {(e.detail.get("sentence"), json.dumps(e.detail.get("evidence"), sort_keys=True))
            for e in history if e.kind == "claim"}
    count = 0
    for claim in check(message, history, cwd=cwd, project=project):
        sentence, evidence = redact(claim.sentence)[0], redact(claim.evidence)[0]
        key = (sentence, json.dumps(evidence, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        store.add(event("claim", source="claim", summary=f"unsupported claim: {sentence[:160]} ({evidence['why']})",
                        detail={"sentence": sentence, "evidence": evidence},
                        decision="warn", severity="medium", rule="unsupported-claim"))
        count += 1
    return count


# --- generic ----------------------------------------------------------------

def _cmd_generic(args: argparse.Namespace) -> int:
    mode = "enforce"
    try:
        data = _read_payload(sys.stdin.read())
        tool = data.get("tool")
        if not isinstance(tool, str) or not tool:
            raise ValueError('input needs a "tool" name')
        cwd = str(data.get("cwd") or os.getcwd())
        rules = _load_rules(args.rules, cwd)
        mode = rules.mode
        call_args = data.get("args") if data.get("args") is not None else {}
        verdict = _evaluate(rules, tool, call_args, cwd)
        event = Event(str(data.get("session") or "unknown"), "hook", "tool_call",
                      agent=str(data.get("agent") or "unknown"), model=str(data.get("model") or "unknown"),
                      tool=tool, summary=_describe(tool, call_args), detail={"args": call_args, "cwd": cwd})
        line = _record_call(event, verdict)
        if verdict.decision == "block":
            print(line, file=sys.stderr)
            return 2
        return 0
    except Exception as e:
        return _fail_closed(e, mode)


# --- install ----------------------------------------------------------------

def _hook_command() -> str:
    # -P: a `tripline/` directory in the project must not shadow the installed package
    return f"{shlex.quote(sys.executable)} -P -m tripline.cli hook claude-code"


def _merge(settings: dict[str, Any], command: str | None) -> dict[str, Any]:
    """`settings` without any Tripline hook, plus ours when `command` is given."""
    out = json.loads(json.dumps(settings))
    hooks = out.get("hooks", {})
    if not isinstance(hooks, dict) or not all(isinstance(v, list) for v in hooks.values()):
        raise ValueError('"hooks" must map event names to lists')
    removed = False
    for name in list(hooks):
        groups = []
        for group in hooks[name]:
            handlers = group.get("hooks") if isinstance(group, dict) else None
            if isinstance(handlers, list):
                kept = [h for h in handlers
                        if not (isinstance(h, dict) and _OURS.search(str(h.get("command", ""))))]
                if len(kept) != len(handlers):
                    removed = True
                    if not kept:
                        continue
                    group = {**group, "hooks": kept}
            groups.append(group)
        if groups or not hooks[name]:
            hooks[name] = groups
        else:
            del hooks[name]
    if command:
        for name in EVENTS:
            group: dict[str, Any] = {"matcher": "*"} if name in _TOOL_EVENTS else {}
            group["hooks"] = [{"type": "command", "command": command, "timeout": 30}]
            hooks.setdefault(name, []).append(group)
        out["hooks"] = hooks
    elif removed and not hooks:
        out.pop("hooks", None)
    return out


def _cmd_install(args: argparse.Namespace) -> int:
    base = Path.home() if args.user else Path(args.project or ".")
    if not base.is_dir():
        raise ValueError(f"{base}: not a directory")
    path = base / ".claude" / "settings.json"
    target = Path(os.path.realpath(path))
    old_text = target.read_text(encoding="utf-8") if target.exists() else ""
    try:
        old = json.loads(old_text) if old_text.strip() else {}
        if not isinstance(old, dict):
            raise ValueError("the top level must be an object")
        new = _merge(old, None if args.uninstall else _hook_command())
    except ValueError as e:
        raise ValueError(f"{path}: {e}; not changed") from e
    if new == old:
        print(f"{path}: " + ("no Tripline hooks to remove" if args.uninstall else "already up to date"))
        return 0
    new_text = json.dumps(new, indent=2, ensure_ascii=False) + "\n"
    before = json.dumps(old, indent=2, ensure_ascii=False) + "\n" if old_text.strip() else ""
    sys.stdout.writelines(difflib.unified_diff(before.splitlines(True), new_text.splitlines(True),
                                               str(path), str(path)))
    if args.dry_run:
        print("dry run: nothing changed")
        return 0
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        backup = target.with_name(f"{target.name}.tripline-bak-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}")
        shutil.copy2(target, backup)
        print(f"backup: {backup}")
    temp = target.with_name(f".{target.name}.tripline-tmp-{os.getpid()}")
    try:
        temp.write_text(new_text, encoding="utf-8")
        if target.exists():
            shutil.copymode(target, temp)
        os.replace(temp, target)
    finally:
        temp.unlink(missing_ok=True)
    print(f"{'removed from' if args.uninstall else 'installed into'} {path}; restart Claude Code to apply")
    return 0
