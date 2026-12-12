"""Parse `strace -f -y` output into Events. Pure: text in, list[Event] out."""
from __future__ import annotations

import posixpath
import re

from ..schema import Event

_LINE = re.compile(r"^(\d+)\s+(.*)$")
_RESUMED = re.compile(r"^<\.\.\. \w+ resumed>(.*)$")
_CALL = re.compile(r"^(\w+)\((.*)\)\s+=\s+(\S+)(?:\s+([A-Z][A-Z0-9_]+))?")
_STR = re.compile(r'^"((?:[^"\\]|\\.)*)"')
_FDPATH = re.compile(r"^\d+<(.*)>$")
_SIMPLE_ESC = {"n": 10, "t": 9, "r": 13, "v": 11, "f": 12, "a": 7, "b": 8}


def unescape(s: str) -> str:
    """Decode the escapes strace uses inside a quoted string."""
    out = bytearray()
    i = 0
    while i < len(s):
        c = s[i]
        if c != "\\" or i + 1 >= len(s):
            out += c.encode("utf-8")
            i += 1
            continue
        n = s[i + 1]
        if n in _SIMPLE_ESC:
            out.append(_SIMPLE_ESC[n])
            i += 2
        elif n == "x" and re.match(r"[0-9a-fA-F]{2}", s[i + 2:i + 4]):
            out.append(int(s[i + 2:i + 4], 16))
            i += 4
        elif n in "01234567":
            m = re.match(r"[0-7]{1,3}", s[i + 1:])
            out.append(int(m.group(0), 8) & 0xFF)
            i += 1 + len(m.group(0))
        else:
            out += n.encode("utf-8")
            i += 2
    return out.decode("utf-8", "replace")


def split_args(s: str) -> list[str]:
    """Split a syscall argument string on top-level commas (quotes/brackets aware)."""
    args, depth, cur, i = [], 0, [], 0
    while i < len(s):
        c = s[i]
        if c == '"':
            j = i + 1
            while j < len(s) and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            cur.append(s[i:j + 1])
            i = j + 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    if cur:
        args.append("".join(cur).strip())
    return args


def _string(tok: str) -> str | None:
    m = _STR.match(tok.strip())
    return unescape(m.group(1)) if m else None


def _mode(flags: str) -> str:
    fl = set(flags.split("|"))
    mode = "rw" if "O_RDWR" in fl else "w" if "O_WRONLY" in fl else "r"
    if mode == "r" and ({"O_CREAT", "O_TRUNC"} & fl):
        mode = "w"
    return mode


def _resolve(path: str, dirfd: str | None, cwd: str) -> str:
    if not path.startswith("/"):
        base = cwd
        if dirfd:
            m = _FDPATH.match(dirfd)
            if m:
                base = m.group(1)
            elif dirfd.startswith("AT_FDCWD<") and dirfd.endswith(">"):
                base = dirfd[len("AT_FDCWD<"):-1]
        path = posixpath.join(base, path)
    return posixpath.normpath(path)


def _exec_argv(tok: str) -> list[str]:
    tok = tok.strip()
    if not tok.startswith("["):
        return []
    i, argv = 1, []
    while i < len(tok):
        m = _STR.match(tok[i:])
        if not m:
            break
        argv.append(unescape(m.group(1)))
        i += m.end()
        if tok[i:i + 3] == "...":
            i += 3
        if tok[i:i + 2] == ", ":
            i += 2
        else:
            break
    return argv


_INET = re.compile(r'sin_port=htons\((\d+)\).*inet_addr\("([^"]*)"\)')
_INET6 = re.compile(r'sin6_port=htons\((\d+)\).*inet_pton\(AF_INET6, "([^"]*)"')
_UNIX = re.compile(r'sun_path=(@?)"((?:[^"\\]|\\.)*)"')


def _parse_call(body: str, cwd: str, pid: int | None) -> Event | None:
    m = _CALL.match(body)
    if not m:
        return None
    name, argstr, ret, errno = m.groups()
    ok = ret not in ("-1", "?")
    err = {"errno": errno} if (not ok and errno) else {}
    args = split_args(argstr)
    if name in ("openat", "open", "creat"):
        if name == "openat":
            if len(args) < 3:
                return None
            dirfd, ptok, flags = args[0], args[1], args[2]
        elif name == "open":
            if len(args) < 2:
                return None
            dirfd, ptok, flags = None, args[0], args[1]
        else:
            if not args:
                return None
            dirfd, ptok, flags = None, args[0], "O_WRONLY|O_CREAT|O_TRUNC"
        p = _string(ptok)
        if not p:
            return None
        return Event("file_open", "strace",
                     {"path": _resolve(p, dirfd, cwd), "mode": _mode(flags), "ok": ok, **err}, pid=pid)
    if name == "execve":
        if len(args) < 2:
            return None
        p = _string(args[0])
        if p is None:
            return None
        return Event("exec", "strace",
                     {"path": _resolve(p, None, cwd), "argv": _exec_argv(args[1]), "ok": ok, **err}, pid=pid)
    if name == "connect":
        if len(args) < 2:
            return None
        addr = args[1]
        cerr = {"errno": errno} if (errno and ret == "-1" and errno != "EINPROGRESS") else {}
        if "AF_INET6" in addr:
            mm = _INET6.search(addr)
            if mm:
                return Event("connect", "strace",
                             {"ip": mm.group(2), "port": int(mm.group(1)), "family": "inet6", **cerr}, pid=pid)
        elif "AF_INET" in addr:
            mm = _INET.search(addr)
            if mm:
                return Event("connect", "strace",
                             {"ip": mm.group(2), "port": int(mm.group(1)), "family": "inet", **cerr}, pid=pid)
        elif "AF_UNIX" in addr:
            mm = _UNIX.search(addr)
            if mm:
                return Event("connect", "strace",
                             {"family": "unix", "path": mm.group(1) + unescape(mm.group(2)), **cerr}, pid=pid)
    return None


def parse_strace(text: str, cwd: str = "/work") -> list[Event]:
    """Parse strace text (-f, ideally -y) into Events, in log order."""
    events: list[Event] = []
    pending: dict[int, str] = {}
    for raw in text.splitlines():
        m = _LINE.match(raw)
        pid: int | None = None
        body = raw
        if m:
            pid, body = int(m.group(1)), m.group(2)
        if body.startswith(("---", "+++")):
            continue
        if body.endswith("<unfinished ...>"):
            pending[pid or 0] = body[: -len("<unfinished ...>")]
            continue
        r = _RESUMED.match(body)
        if r:
            prefix = pending.pop(pid or 0, None)
            if prefix is None:
                continue
            body = prefix + r.group(1)
        ev = _parse_call(body, cwd, pid)
        if ev is not None:
            events.append(ev)
    return events
