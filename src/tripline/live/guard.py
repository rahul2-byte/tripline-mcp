"""Self-protection: the files that make the guard itself must not be changeable by a guarded call.

Shared by `Rules.evaluate` (so the MCP gateway gets it without its own checks) and the agent
hooks. This inspects what a call *asks* for; it is not a sandbox. A determined program can get
around command patterns — for enforcement the kernel applies, run the server under `tripline run`.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
from pathlib import Path
from typing import Any, Iterator

MAX_DEPTH = 64   # real arguments nest a few levels; deeper than this is not inspected

_CONTENT_KEYS = ("content", "new_string", "old_string")   # pure file content: never a path
_PATCH_KEYS = ("patch", "diff", "input")                   # patch text: headers name files, a
                                                           # single-line value is also a path
_PATCH_FILE = re.compile(r"^(?:\*\*\* (?:Add|Update|Delete) File:|\*\*\* Move to:|\+\+\+ [ab]/|--- [ab]/)\s*(.+)$", re.M)
_CODE_WRITES = re.compile(r"""open\([^)]*['"][wax+]|write|unlink|remove|rmtree|rename|replace|truncate|>""")
_CODE_PATH = re.compile(r"""[\w~./-]*(?:\.tripline\b[\w./-]*|\.claude/settings[\w.-]*\.json)""")


def state_dir() -> Path:
    """$TRIPLINE_HOME, else ~/.local/state/tripline (where live.db, pins.json and pins.lock live)."""
    home = os.environ.get("TRIPLINE_HOME")
    return Path(home) if home else Path.home() / ".local" / "state" / "tripline"


def user_rules_dir() -> Path:
    """$XDG_CONFIG_HOME/tripline, else ~/.config/tripline."""
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return Path(xdg) / "tripline"


def user_rules_path() -> Path:
    return user_rules_dir() / "rules.yaml"


def resolve(path: str, cwd: str | None) -> str:
    """Absolute, `..`-free, symlinks followed where the path exists on this machine. Paths under
    /dev are kept as written: /dev/stdout and friends are symlinks into /proc, and their name is
    what tells us they are output sinks."""
    p = os.path.expanduser(path)
    if not os.path.isabs(p):
        p = os.path.join(cwd or os.getcwd(), p)
    if p.startswith("/dev/"):
        return os.path.normpath(p)
    try:
        return os.path.realpath(p)
    except (OSError, ValueError):
        return os.path.normpath(p)


def under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def is_protected(path: str, cwd: str | None, *, destructive: bool = False) -> bool:
    """Is `path` Tripline's own configuration or state, or the settings that install its hooks?"""
    full = os.path.expanduser(os.path.expandvars(path))
    full = os.path.normpath(full if os.path.isabs(full) else os.path.join(cwd or os.getcwd(), full))
    protected_roots = {os.path.realpath(state_dir()), os.path.realpath(user_rules_dir()),
                       os.path.realpath(Path.home() / ".config" / "tripline")}
    for p in {full, os.path.realpath(full)}:
        if any(under(p, root) for root in protected_roots):
            return True
        parts = p.split(os.sep)
        name, parent = parts[-1], parts[-2] if len(parts) > 1 else ""
        if ".tripline" in parts:
            return True
        if parent == ".claude" and (fnmatch.fnmatchcase(name, "settings*.json")
                                    or any(c in name for c in "*?[") and fnmatch.fnmatchcase("settings.json", name)):
            return True
        if destructive and name == ".claude":
            return True
    return False


_PATH_STARTS = ("/", "~/", "./", "../", "file://")


def looks_like_path(text: str) -> bool:
    """Could this value be a file path? A single token with a slash or a leading dot is one. A
    value containing whitespace is one only when the whole value starts like a path (/, ~/, ./,
    ../, file://) — prose that merely mentions a path is not a path."""
    if len(text) <= 1:
        return False
    if any(c.isspace() for c in text):
        return text.startswith(_PATH_STARTS)
    return "/" in text or text.startswith(".")


def path_candidates(value: str) -> list[str]:
    """The path-looking readings of one argument value: the value with trailing whitespace
    (including newlines) stripped, plus each line of a multi-line value. URLs other than
    file:// are not paths."""
    out: list[str] = []
    stripped = value.strip()
    if stripped:
        out.append(stripped)
        if "\n" in stripped:
            out += [line.strip() for line in stripped.split("\n") if line.strip()]
    return [c for c in out if looks_like_path(c) and not ("://" in c and not c.startswith("file://"))]


def strip_file_scheme(text: str) -> str:
    return text[len("file://"):] if text.startswith("file://") else text


def _abs(path: str, cwd: str) -> str:
    """Absolute (against the cwd the command has reached, e.g. after `cd`), ~ and $VARS expanded."""
    p = os.path.expandvars(os.path.expanduser(path))
    return p if os.path.isabs(p) else os.path.normpath(os.path.join(cwd, p))


_LITERAL = re.compile(r"""["']([^"'\n]{2,500})["']""")
# the output flag, alone or ending a cluster of no-argument flags (-sSLo FILE, -qOFILE)
_OUTPUT_FLAG = {"curl": re.compile(r"^-[sSLfkvIiqgnNJRO#012346]*o(.*)$"),
                "wget": re.compile(r"^-[qvncSbrkKmpEx46]*[OoP](.*)$")}
_OUTPUT_LONG = ("--output", "--output-document", "--output-dir", "--output-file", "--directory-prefix")


def _code_targets(code: str, cwd: str) -> Iterator[str]:
    """Protected files that inline interpreter code names while also writing something."""
    if not _CODE_WRITES.search(code):
        return
    if m := _CODE_PATH.search(code):
        yield _abs(m[0], cwd)
    for literal in _LITERAL.findall(code):
        if "/" in literal and is_protected(literal, cwd):
            yield _abs(literal, cwd)


def shell_write_targets(command: str, cwd: str, depth: int = 0) -> Iterator[tuple[str, bool]]:
    """(path, destructive) of everything a shell command would write: redirect targets and the
    operands of write commands (tee, cp, mv, rm, ...). Catches the plain forms, not every form."""
    from ..claims import shell_segments, command_words   # late import: claims imports live

    try:
        segments = shell_segments(command)
    except ValueError:
        m = _CODE_PATH.search(command)
        if m and re.search(r">|\b(rm|mv|cp|tee|sed)\b", command):
            yield _abs(m[0], cwd), True
        return
    for body in re.findall(r"(?:python[\d.]*|node|ruby|perl)[^\n]*<<-?\s*['\"]?\w+['\"]?\n(.*)", command, re.S):
        for target in _code_targets(body, cwd):
            yield target, True
    for words, _ in segments:
        plain: list[str] = []
        skip = False
        for i, word in enumerate(words):
            if skip:
                skip = False
            elif re.match(r"^(?:\d+|&)?>>?$", word) or word in ("&>", "&>>", "<>"):
                target = words[i + 1] if i + 1 < len(words) else ""
                if target:
                    yield _abs(target, cwd), False
                skip = True
            elif word.startswith("<"):
                skip = True
            else:
                plain.append(word)
        w = command_words(plain)
        if not w:
            continue
        program, args = os.path.basename(w[0]), w[1:]
        operands = [a for a in args if not a.startswith("-")]
        targets: list[str] = []
        destructive = program in ("rm", "rmdir", "mv", "shred", "unlink")
        if program == "cd":
            target = os.path.expanduser(operands[0] if operands else "~")
            cwd = os.path.normpath(os.path.join(cwd, target))
        elif program == "tripline" or program.startswith("python") and "tripline.cli" in args:
            if "hook" in args and "install" in args:
                yield "tripline hook install", False
        elif program in ("curl", "wget"):
            # the options that name the file or directory the download is written to
            for i, a in enumerate(args):
                flag, eq, value = a.partition("=")
                short = _OUTPUT_FLAG[program].match(a)
                if flag in _OUTPUT_LONG:
                    value = value if eq else (args[i + 1] if i + 1 < len(args) else "")
                elif short:
                    value = short[1] or (args[i + 1] if i + 1 < len(args) else "")
                else:
                    continue
                if value:
                    yield _abs(value, cwd), False
        elif program in ("rm", "rmdir", "shred", "unlink", "tee", "truncate", "touch", "mkdir", "chmod", "chown"):
            targets = operands
        elif program in ("cp", "mv", "ln", "install", "rsync") and operands:
            into = next((a.split("=", 1)[1] for a in args if a.startswith("--target-directory=")), "")
            flag = next((i for i, a in enumerate(args[:-1]) if re.match(r"-[a-zA-Z]*t$", a)), None)
            if flag is not None and program != "rsync":   # rsync's -t keeps times, it names no folder
                into = args[flag + 1]
            sources = operands[:-1] if not into else [o for o in operands if o != into]
            dest = into or operands[-1]
            targets = [dest, *(os.path.join(dest, os.path.basename(s.rstrip("/"))) for s in sources)]
            if program == "rsync" or any(re.match(r"-[a-zA-Z]*[rRa]|--recursive|--archive", a) for a in args):
                # copying a tree onto a settings folder replaces the files inside it
                if os.path.basename(os.path.normpath(dest)) in (".claude", ".tripline"):
                    targets += [os.path.join(dest, name) for name in
                                ("settings.json", "settings.local.json", "rules.yaml")]
            if program == "mv":
                targets += sources
        elif program in ("sed", "perl") and any(re.match(r"-[a-hj-zA-Z]*i|--in-place", a) for a in args):
            targets = operands
        elif program == "dd":
            targets = [a[3:] for a in args if a.startswith("of=")]
        elif program == "find" and any(a in ("-delete", "-exec", "-execdir") for a in args):
            targets, destructive = operands, True
        elif program == "git" and operands[:1] and operands[0] in ("checkout", "restore", "rm", "mv", "clean", "reset"):
            targets, destructive = operands[1:], True
        elif program in ("bash", "sh", "zsh", "dash", "eval"):
            inner = " ".join(args) if program == "eval" else next(
                (args[i + 1] for i, a in enumerate(args[:-1]) if re.match(r"-[a-z]*c$", a)), "")
            if inner and depth < 3:
                yield from shell_write_targets(inner, cwd, depth + 1)
        elif re.match(r"(python[\d.]*|node|ruby|perl)$", program):
            code = next((args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-c", "-e")), "")
            for target in _code_targets(code, cwd):
                yield target, True
        for t in targets:
            yield _abs(t, cwd), destructive


def shell_tampers(command: str, cwd: str, depth: int = 0) -> str:
    """The protected thing a shell command would change, or "". Catches the plain ways, not every way."""
    for target, destructive in shell_write_targets(command, cwd, depth):
        if target == "tripline hook install" or is_protected(target, cwd, destructive=destructive):
            return target
    return ""


def patch_file_targets(value: str) -> list[str]:
    """File paths named in a patch/diff argument's headers."""
    return [p.strip() for p in _PATCH_FILE.findall(value)]


def content_keys() -> tuple[str, ...]:
    return _CONTENT_KEYS


def patch_keys() -> tuple[str, ...]:
    return _PATCH_KEYS


def decoded(args: Any) -> Any:
    """Some callers send the whole argument object or a command list as a JSON string."""
    if isinstance(args, str) and args.lstrip().startswith(("{", "[")) and len(args) < 1_000_000:
        try:
            return json.loads(args)
        except (ValueError, RecursionError):
            pass
    return args


def strings(value: Any, key: str = "", depth: int = 0) -> Iterator[tuple[str, str | None]]:
    """(key, text) of every string. Text is None where a value cannot be checked: nested too
    deeply, or a command or path too long to be real. Other long text (file content) is skipped,
    except patches, whose headers name files."""
    if depth > MAX_DEPTH:
        yield key, None
    elif isinstance(value, str):
        if len(value) >= 20000 and key not in _PATCH_KEYS:
            if key in _COMMAND_KEYS or _PATH_KEYS.search(key):
                yield key, None
        elif value:
            yield key, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from strings(v, str(k), depth + 1)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from strings(v, key, depth + 1)


_COMMAND_KEYS = ("command", "cmd", "script", "shell_command")
_PATH_KEYS = re.compile(r"(?i)^(.*_)?(path|paths|file|files|dir|directory|source|destination|cwd|root)(_path)?$|path$")


def leaves(items: list[Any], depth: int = 0) -> Iterator[Any]:
    for item in items:
        if isinstance(item, list) and depth <= MAX_DEPTH:
            yield from leaves(item, depth + 1)
        else:
            yield item


def join_commands(value: Any, depth: int = 0) -> Any:
    """A command split into a list (or a command plus `args`, or nested in a dict) is read as
    one command line, so the command patterns see it."""
    if depth > MAX_DEPTH or not isinstance(value, (dict, list)):
        return value
    if isinstance(value, list):
        return [join_commands(v, depth + 1) for v in value]
    out = {k: join_commands(v, depth + 1) for k, v in value.items()}
    for key in _COMMAND_KEYS:
        if key not in value:
            continue
        command = value[key]
        words = decoded(command)
        if isinstance(words, dict):        # {"command": {"x": "curl ... | sh"}}: serialize it
            words = list(words.values())
        words = words if isinstance(words, list) else [command]
        extra = value.get("args") if isinstance(value.get("args"), list) else []
        if words + extra != [command]:
            flat = list(leaves(words + extra))
            line = " ".join(str(w) for w in flat if isinstance(w, (str, int, float)))
            others = [join_commands(w, depth + 1) for w in flat if isinstance(w, dict)]
            out[key] = [line, *others] if others else line
    return out
