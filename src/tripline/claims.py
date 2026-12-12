"""Deterministic checks of an agent's final message against what was recorded.

This is not hallucination detection. It recognises a few plainly worded claims ("the tests
pass", "I created `x.py`") and reports one only when the recorded session contradicts it.
Whenever the wording or the record is ambiguous, it says nothing.
"""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass
from typing import Any, Iterable

from .live import Event

SHELL_TOOLS = ("bash", "shell", "run_command", "execute_command", "terminal", "exec_command")
_SEPARATORS = {";", "&&", "||", "|", "&", "|&", "(", ")", ";;"}


@dataclass(frozen=True)
class Claim:
    sentence: str
    evidence: dict[str, Any]


# --- shell ------------------------------------------------------------------

_HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_]\w*)\1([^\n]*)\n(.*?)(?:^[ \t]*\2[ \t]*$|\Z)", re.S | re.M)


def shell_segments(command: str) -> list[tuple[list[str], str]]:
    """Split a command line into (words, operator that follows) pairs. Heredoc bodies are dropped.

    Raises ValueError on unbalanced quotes.
    """
    command = _HEREDOC.sub(lambda m: f" {m.group(3)}\n", command).replace("\\\n", " ")
    lex = shlex.shlex(command.replace("\n", " ; "), posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = ""
    out: list[tuple[list[str], str]] = []
    words: list[str] = []
    for token in lex:
        if token in _SEPARATORS:
            if words:
                out.append((words, token))
                words = []
        else:
            words.append(token)
    if words:
        out.append((words, ""))
    return out


def command_words(words: list[str]) -> list[str]:
    """Drop variable assignments and wrappers (`sudo`, `env`, `uv run`, ...) before the program."""
    w = list(words)
    while w:
        head = os.path.basename(w[0])
        if re.match(r"^[A-Za-z_]\w*=", w[0]) or head in ("sudo", "env", "nohup", "command", "time", "xargs",
                                                         "nice", "stdbuf", "exec"):
            w = w[1:]
        elif head == "timeout":
            w = w[1:]
            while w and (w[0].startswith("-") or re.match(r"^\d+(\.\d+)?[smhd]?$", w[0])):
                w = w[1:]
        elif head in ("uv", "poetry", "pdm", "hatch", "rye", "pipenv") and w[1:2] == ["run"]:
            w = w[2:]
            while w and w[0].startswith("-"):
                w = w[2:] if w[0] in ("--with", "--python", "--group", "--extra", "--project", "-p") else w[1:]
        elif head in ("npx", "bunx", "uvx"):
            w = w[1:]
            while w and w[0].startswith("-"):
                w = w[1:]
        elif w[0].startswith("-") and len(w) > 1:   # option of a wrapper just removed
            w = w[1:]
        else:
            break
    return w


_CHECKS: dict[str, tuple[str, ...]] = {
    "test": (r"(pytest|py\.test|tox|nox|jest|vitest|rspec|ctest|phpunit)\b",
             r"python[\d.]* -m (pytest|unittest)\b", r"(npm|pnpm|yarn|bun) (run )?(test|t)\b",
             r"(go|cargo|deno|mix|dotnet|swift) test\b", r"cargo nextest\b", r"(make|just) (\S+ )*(test|check)\b",
             r"(mvn|mvnw|gradle|gradlew) (\S+ )*(test|verify|check)\b"),
    "build": (r"(npm|pnpm|yarn|bun) (run )?build\b", r"(cargo|go|uv|docker|dotnet|swift|next|vite) build\b",
              r"(make|just)( (build|all))?$", r"(make|just) (\S+ )*build\b", r"tsc\b", r"cmake --build\b",
              r"(mvn|mvnw) (\S+ )*(compile|package|install)\b", r"(gradle|gradlew) (\S+ )*(build|assemble)\b",
              r"python[\d.]* -m build\b"),
    "lint": (r"ruff( check)?\b(?! format)", r"(flake8|pylint|eslint|golangci-lint|shellcheck|biome)\b",
             r"(npm|pnpm|yarn|bun) (run )?lint\b", r"cargo clippy\b", r"go vet\b", r"(make|just) (\S+ )*lint\b",
             r"python[\d.]* -m (ruff|flake8|pylint)\b"),
}
# Programs that cannot themselves test, build or lint. Anything else might, so we stay silent.
_INERT = frozenset("""ls cat head tail grep rg find fd wc pwd cd echo printf true false which type file stat du df
    tree git gh diff sort uniq cut tr sed awk mkdir touch cp mv rm ln chmod date whoami uname env export
    sleep basename dirname realpath readlink jq yq test [ less more sha256sum md5sum curl wget""".split())


def _program(words: list[str]) -> str:
    w = command_words(words)
    return " ".join([os.path.basename(w[0]), *w[1:]]) if w else ""


def _outcome(command: str, category: str, success: bool) -> str | None:
    """"passed" / "failed" for this category, "unknown" if the status proves nothing, None if unrelated."""
    try:
        segments = shell_segments(command)
    except ValueError:
        return "unknown"
    for i, (words, _) in enumerate(segments):
        if any(re.match(rx, _program(words)) for rx in _CHECKS[category]):
            later = [op for _, op in segments[i:-1]]
            if any(op != "&&" for op in later):       # `| tail`, `|| true`, `; echo` hide the status
                return "unknown"
            if success:
                return "passed"
            return "unknown" if later else "failed"   # a later `&&` step may be what failed
    return None


def _might_check(command: str) -> bool:
    try:
        segments = shell_segments(command)
    except ValueError:
        return True
    programs = [command_words(words) for words, _ in segments]
    known = [rx for patterns in _CHECKS.values() for rx in patterns]
    return any(w and os.path.basename(w[0]) not in _INERT
               and (os.path.basename(w[0]) in ("make", "just") or not any(re.match(rx, _program(w)) for rx in known))
               for w in programs)


def _command_claim(category: str, history: list[Event], complete: bool) -> dict[str, Any] | None:
    blocked = {e.detail.get("tool_use_id") for e in history if e.kind == "tool_call" and e.decision == "block"}
    finished = {e.detail.get("tool_use_id") for e in history if e.kind == "tool_result"}
    unsure = later_maybe = False   # later_maybe: after `last`, something else may have checked
    last: tuple[str, str, int] | None = None
    for e in history:
        if e.kind not in ("tool_call", "tool_result"):
            continue
        args = e.detail.get("args")
        args = args if isinstance(args, dict) else {}
        command = args.get("command")
        use_id = e.detail.get("tool_use_id")
        if e.tool.lower() not in SHELL_TOOLS or not isinstance(command, str):
            if e.tool.startswith("mcp__") and re.search(r"(?i)run|exec|test|build|lint|shell|command", e.tool):
                unsure = True
            continue
        if e.kind == "tool_call":
            if use_id not in finished and use_id not in blocked:
                unsure = True   # ran or not: we never saw how it ended
            continue
        outcome = _outcome(command, category, bool(e.detail.get("success")))
        if args.get("run_in_background") and outcome:
            outcome = "unknown"
        if outcome:
            last, later_maybe = (outcome, command, e.id), False
        elif e.detail.get("success") and _might_check(command):
            unsure = later_maybe = True
    if last and last[0] == "failed" and not later_maybe:
        return {"why": f"last recorded {category} command failed", "category": category,
                "command": last[1], "event_id": last[2]}
    if last or unsure or not complete:
        return None
    return {"why": f"no successful {category} command recorded", "category": category}


# --- files ------------------------------------------------------------------

_EXT = ("py|pyi|js|jsx|mjs|cjs|ts|tsx|md|rst|txt|json|jsonl|yaml|yml|toml|ini|cfg|sh|bash|zsh|go|rs|java|kt|"
        "c|h|cc|cpp|hpp|cs|rb|php|swift|css|scss|html|vue|svelte|sql|xml|csv|lock|env|proto|tf|ipynb")
_FILE_CLAIM = re.compile(
    r"^(?:(?:Done|Also|Then|Finally|Next)[,:.]?\s+)?(?:I(?:'ve| have)?\s+(?:also\s+|then\s+|now\s+)?)?"
    r"(?i:created|edited|updated|modified|wrote|added)\s+"
    r"(?:(?:a|the)\s+)?(?:new\s+)?(?:(?:test|config|module|script)\s+)?(?:file\s+)?"
    rf"(?P<q>`?)(?P<path>~?[\w./-]*\w\.(?:{_EXT}))(?P=q)(?=$|[.,;:!()]|\s+(?:with|to|in|for|at|under|and|that|which|containing|so|—|–|-)\b|\s*[—–])")
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "target", "dist", "build"}
_WALK_LIMIT = 20000


def _exists(path: str, roots: list[str]) -> bool | None:
    """True/False, or None when the tree is too big to be sure."""
    path = os.path.expanduser(path)
    if os.path.isabs(path):
        return os.path.lexists(path)
    path = os.path.normpath(path)
    if any(os.path.lexists(os.path.join(r, path)) for r in roots):
        return True
    if set(path.split(os.sep)) & _SKIP_DIRS:
        return None
    seen = 0
    for root in roots:
        for directory, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
            seen += len(dirs) + len(files)
            if seen > _WALK_LIMIT:
                return None
            if any(("/" + os.path.join(directory, f)).endswith("/" + path) for f in files):
                return True
    return False


def _file_claim(sentence: str, history: list[Event], roots: list[str]) -> dict[str, Any] | None:
    m = _FILE_CLAIM.match(sentence)
    if not m or not (m["q"] or "/" in m["path"]):
        return None
    path = m["path"]
    name = os.path.basename(path)
    for e in history:
        if e.kind == "tool_result" and e.detail.get("success"):
            args = e.detail.get("args")
            if isinstance(args, dict) and e.tool.lower() not in ("read", "grep", "glob") \
                    and any(name in str(v) for k, v in args.items() if k not in ("content", "new_string")):
                return None
    if _exists(path, roots) is not False:
        return None
    return {"why": "no successful write recorded and the file does not exist", "category": "file", "path": path}


# --- sentences --------------------------------------------------------------

# Words that turn a statement into a plan, a condition, a question, a denial or someone else's words.
_HEDGE = re.compile(
    r"(?i)n't\b|'ll\b|\b(not|no|none|never|cannot|will|would|should|shall|could|might|may|can|must|if|once|when|"
    r"after|until|unless|before|whether|need|needs|want|wants|expect|expected|assume|assuming|hope|plan|going|"
    r"let's|please|ensure|verify|confirm|check that|sure|so|to|you|your|except|but|fail|fails|failed|failing|"
    r"previously|earlier|reportedly|according|says|said|claims|CI|upstream|likely|probably|presumably|think|"
    r"believe|seem|seems|appear|appears|todo|ensures|ensuring|makes|making|case|cases|where|how|[1-9]\d* (failures|errors))\b")
_HARMLESS = re.compile(r"(?i)\b(with )?(no|zero|0) (errors|warnings|failures|issues)\b")
_END = r"(?=\s*(?:$|[.!,;()\[—–]|-\s|(?:now|successfully|cleanly|locally|with|and)\b))"
_PASS = r"(?:now |all |also |still |are |is |have |has )*(?:pass(?:es|ed|ing)?|green)"
_CLAIMS = {
    "test": rf"\b(?:tests?|test suite|pytest)\s+{_PASS}{_END}",
    "build": rf"\bbuild\s+(?:now |also |still |is )*(?:pass(?:es|ed|ing)?|succe(?:eds|eded|ssful)|green){_END}",
    "lint": rf"\b(?:lint|linting|linter|ruff|eslint)(?: check)?\s+(?:(?:{_PASS})|(?:now |is )*clean){_END}",
}


def sentences(text: str) -> Iterable[str]:
    """Plain prose sentences: no code blocks, quotes, tables or quoted strings."""
    fence = ""
    for line in text.splitlines():
        stripped = line.strip()
        marker = re.match(r"(`{3,}|~{3,})", stripped)
        if fence:
            if marker and marker[1].startswith(fence):
                fence = ""
            continue
        if marker:
            fence = marker[1]
            continue
        if not stripped or stripped[0] in ">|" or (line.startswith(("    ", "\t")) and not re.match(r"[-*+\d]", stripped)):
            continue
        stripped = re.sub(r"^(#+\s+|[-*+]\s+|\d+[.)]\s+)+", "", stripped).replace("**", "").replace("__ ", " ")
        yield from (s for s in re.split(r"(?<=[.!?])\s+", stripped) if s)


def check(message: str, history: list[Event], *, cwd: str, project: str | None = None) -> list[Claim]:
    """Claims in `message` that the recorded `history` of one session (oldest first) does not support.

    "Never ran" is only reported when the history starts with the session's own start.
    """
    complete = bool(history) and history[0].kind == "session_start" \
        and history[0].detail.get("source") in ("startup", "clear")
    roots = [r for r in dict.fromkeys((cwd, project or cwd)) if r]
    out: list[Claim] = []
    for sentence in sentences(message):
        if sentence.rstrip("*_) ").endswith("?"):
            continue
        prose = re.sub(r'"[^"]*"|“[^”]*”|(?<!\w)\'[^\']*\'(?!\w)', " QUOTE ", sentence)
        # file names inside backticks must not count as hedges
        judged = _HARMLESS.sub("", re.sub(r"`[^`]*[./ ][^`]*`", "X", prose))
        if _HEDGE.search(judged) or re.match(r"(?i)(make|get|keep|run|check|see)\b", judged):
            continue
        evidence = _file_claim(prose, history, roots)
        if evidence:
            out.append(Claim(sentence, evidence))
        for category, rx in _CLAIMS.items():
            if re.search(rx, judged.replace("`", ""), re.I):
                evidence = _command_claim(category, history, complete)
                if evidence:
                    out.append(Claim(sentence, evidence))
    return out
