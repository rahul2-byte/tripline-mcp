"""Remove secrets before anything is stored or shown.

Best effort by pattern: it catches common key formats, `NAME=value` / `NAME: value`
assignments and secret-named fields (`password`, `token`, `api_key`, `key`, ...) in
JSON-like structures, quoted values (both quote styles, escaped quotes, unterminated
quotes), `--flag value` / `--flag=value` command-line secrets, `-p` passwords of database
clients, `sshpass` and `docker login`, and URL
userinfo passwords (`https://user:pass@host`). Strongly secret names mask any non-empty
value, so a 7-character password is still masked.

Two deliberate trade-offs:
- A field named exactly `key` (or ending in `_key`/`-key`) is only masked when its value is
  at least 8 characters, so an ordinary sort key like `{"key": "name"}` stays readable.
- Identifier-shaped names (`session_id`, `token_count`, `auth_type`, `max_tokens`, ...) stay
  readable; names *ending* in a secret word (`session_token`, `access_token`, `x-auth`) are
  masked.

It cannot recognise every secret; treat the database as sensitive.

Every pattern is bounded (no nested unbounded quantifiers), so scrubbing stays linear in
the input length even on hostile input; tests/test_guard_redact_ui.py times it.
"""
from __future__ import annotations

import re
from typing import Any

MASK = "[redacted:{}]"
MAX_STRING = 4000

# A value after `=`/`:`/a flag: a closed quoted string (either quote style, escaped quotes
# allowed), an unterminated quote (masked to the end of the string), or a bare run that may
# contain glued quotes (TOKEN=abc"quotedsecret"). The bare run is possessive and stops at
# `=`, and the trailing guard rejects a value that is really the name of another
# `name=` assignment, so `note: token = "x"` still lets `token` match on its own.
_GUARD = r"""(?!\s{0,20}[=:]\s{0,20}["']?[A-Za-z0-9_.\-])"""
_VALUE = (r"("
          r"""\"(?:[^\"\\]|\\.)*+\""""
          r"""|'(?:[^'\\]|\\.)*+'"""
          r"""|\"(?:[^\"\\]|\\.)*+\Z"""
          r"""|'(?:[^'\\]|\\.)*+\Z"""
          r"|[^\s,;=]++"
          r")" + _GUARD)

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S)),
    ("aws-key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("api-key", re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("google-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("jwt", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}")),
    ("bearer", re.compile(r"(?i)(?<=\bbearer )[A-Za-z0-9._~+/-]{16,}=*")),
    # scheme://user:password@host - mask the password, keep user and host. A port
    # (https://host:8080/x) has no `@`, so it does not match.
    ("url-password", re.compile(
        r"""(?i)(?<![A-Za-z0-9+.\-])([a-z][a-z0-9+.\-]{0,30}://[^/\s:@'"]{1,200}:)([^\s@/'"]+)(@)""")),
    # NAME=value where the bare value itself contains "=" (password=x=y). The general pattern
    # below stops at "=", so secret-looking names are handled whole here first. The lookahead
    # keeps other names from consuming a secret assignment that follows them.
    ("assignment", re.compile(
        r"(?i)(?<![A-Za-z0-9_])(?=[A-Za-z0-9_.\-]{0,80}?(?:pass|secret|token|key|auth|credential|cookie|session|bearer))"
        r"([A-Za-z0-9_.\-]{1,200}+)([\"']?\s{0,20}[=:]\s{0,20})"
        r"(?!\[redacted)([^\s,;&\"'=]{0,256}+=[^\s,;&\"']*+)")),   # bounded: stays linear
    # NAME=value, NAME: value, --flag=value; the value is group 3 (quotes included when
    # quoted). The name (group 1, possessive: the separator's characters are never in the
    # name class, so there is nothing to backtrack) is classified in Python by _classify(),
    # which respects word boundaries ("monkey" is not a key name).
    ("assignment", re.compile(
        r"(?i)(?<![A-Za-z0-9_])([A-Za-z0-9_.\-]{1,200}+)([\"']?\s{0,20}[=:]\s{0,20})"
        r"(?!\[redacted)" + _VALUE)),
    # --flag value (space-separated) inside a longer string; the value is group 3
    ("flag", re.compile(
        r"(?<![A-Za-z0-9_=-])(-{1,2}[A-Za-z0-9][A-Za-z0-9_.\-]{0,80}+)(\s+)(?!\[redacted)(?!\-)" + _VALUE)),
    # -p VALUE / -pVALUE, only after a program where -p takes a password: `mkdir -p`, `cp -p`,
    # `find -print` and `docker run -p` are everywhere and must stay readable
    ("password-flag", re.compile(
        r"(?<![\w.\-])((?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|mongo|mongosh|sshpass|"
        r"(?:docker|podman)[ \t]{1,5}login)(?![\w\-])[^;&|\n]{0,200}?[ \t]-p)([ \t]{0,5})(?!\[redacted)" + _VALUE)),
)
_PASSWORD_PROGRAMS = frozenset(("mysql", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump",
                                "mongo", "mongosh", "sshpass"))
# a whole list element that is just a flag, e.g. ["--key", "value"] in an argv list
_FLAG_ONLY = re.compile(r"^-{1,2}([A-Za-z0-9](?:[A-Za-z0-9_.\-]{0,80}[A-Za-z0-9])?)$")

# names that are secret wherever they appear in the name (substring, like main's matcher)
_STRONG_SUBSTRINGS = ("password", "passwd", "passphrase", "secret", "credential", "cookie", "authorization")
# strong only as a suffix, so "access_token"/"x-auth" are secrets but "token_count"/
# "session_id"/"auth_type" are identifiers and stay readable
_AMBIGUOUS_SUFFIX = ("token", "auth", "session", "bearer")


def _classify(name: str) -> tuple[bool, bool]:
    """(strongly secret, key-like) for a field or flag name.

    Unambiguous words match as substrings ("aws_secret_access_key"); ambiguous ones only as
    a suffix, so identifier-shaped names stay readable; "monkey"/"author" are not secrets.
    """
    low = name.lower()
    strong = (any(s in low for s in _STRONG_SUBSTRINGS) or low.endswith(_AMBIGUOUS_SUFFIX)
              or "api_key" in low or "apikey" in low)
    words = [w for w in re.split(r"[^a-z0-9]+", low) if w]
    keylike = bool(words) and words[-1] == "key"   # "monkey" is one word, not "key"
    return strong, keylike


def _quote_wrap(value: str, kind: str) -> str:
    """The mask for a value that includes its surrounding quotes, if it had them."""
    q = value[:1] if value[:1] in ('"', "'") else ""
    if not q:
        return MASK.format(kind)
    close = q if len(value) >= 2 and value.endswith(q) else ""   # unterminated: mask to the end
    return q + MASK.format(kind) + close


def _mask_value(name: str, value: str, hits: set[str], kind: str) -> str | None:
    """Replacement for `value` (quotes included) when `name` makes it secret, else None."""
    name = name.lstrip("-")
    bare = value.strip("\"'")
    strong, keylike = _classify(name)
    if strong or (keylike and len(bare) >= 8):
        hits.add(kind)
        return _quote_wrap(value, kind)
    return None


def _scrub(text: str, hits: set[str]) -> str:
    for name, rx in _PATTERNS:
        if name in ("assignment", "flag"):
            def sub(m: re.Match[str], name: str = name) -> str:
                field = m.group(1).lstrip("-") if name == "flag" else m.group(1)
                masked = _mask_value(field, m.group(3), hits, name)
                return m.group(0) if masked is None else m.group(1) + m.group(2) + masked
        elif name == "password-flag":
            def sub(m: re.Match[str]) -> str:
                hits.add("flag")
                return m.group(1) + m.group(2) + _quote_wrap(m.group(3), "flag")
        elif name == "url-password":
            def sub(m: re.Match[str]) -> str:
                hits.add("url-password")
                return m.group(1) + MASK.format("url-password") + m.group(3)
        else:
            def sub(m: re.Match[str], name: str = name) -> str:
                hits.add(name)
                return MASK.format(name)
        text = rx.sub(sub, text)
    return text


def _mask_password_argv(argv: Any, out: list[Any], hits: set[str]) -> None:
    """["mysql", "-p", "x"] / ["mysql", "-px"]: the argv form of the password-flag pattern."""
    words = [a.rsplit("/", 1)[-1] if isinstance(a, str) else "" for a in argv]
    login = len(words) > 1 and words[0] in ("docker", "podman") and words[1] == "login"
    if not words or not (login or words[0] in _PASSWORD_PROGRAMS):
        return
    for i in range(1, len(argv)):
        word = argv[i]
        if not isinstance(word, str) or not word.startswith("-p"):
            continue
        j = i if len(word) > 2 else i + 1
        if j < len(out) and isinstance(out[j], str) and "[redacted:" not in out[j]:
            out[j] = ("-p" if j == i else "") + MASK.format("flag")
            hits.add("flag")


def redact(value: Any) -> tuple[Any, list[str]]:
    """Return (copy of `value` with secrets masked and long strings cut, sorted secret kinds found)."""
    hits: set[str] = set()

    def walk(v: Any, depth: int) -> Any:
        if depth > 20:
            return "[too deeply nested]"
        if isinstance(v, str):
            v = _scrub(v, hits)
            return v if len(v) <= MAX_STRING else v[:MAX_STRING] + f"… [{len(v) - MAX_STRING} more characters]"
        if isinstance(v, dict):
            out = {}
            for k, x in v.items():
                if isinstance(x, str) and x:
                    masked = _mask_value(str(k), x, hits, "named-field")
                    out[str(k)] = masked if masked is not None else walk(x, depth + 1)
                else:
                    out[str(k)] = walk(x, depth + 1)
            return out
        if isinstance(v, (list, tuple)):
            out = [walk(x, depth + 1) for x in v]
            for i in range(len(out) - 1):  # ["--flag", "value"]: mask the value after a secret flag
                if isinstance(v[i], str) and isinstance(out[i + 1], str):
                    m = _FLAG_ONLY.match(v[i])
                    if m:
                        nxt = out[i + 1]
                        if nxt and not nxt.startswith("[redacted:"):
                            masked = _mask_value(m.group(1), nxt, hits, "flag")
                            if masked is not None:
                                out[i + 1] = masked
            _mask_password_argv(v, out, hits)
            return out
        if v is None or isinstance(v, (bool, int, float)):
            return v
        return walk(str(v), depth + 1)

    return walk(value, 0), sorted(hits)
