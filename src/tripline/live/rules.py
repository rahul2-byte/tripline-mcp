"""Rules for live tool calls, shared by the MCP gateway and the coding-agent hooks.

This is a guardrail on what an agent *asks* to do. It reads the arguments of a call; it is not
a sandbox. A determined program can get around command patterns. For enforcement the kernel
applies, run the server under `tripline run` / the sandboxed gateway.

Where the rules come from (later files win, except the project file, which may only tighten):

1. the built-in defaults;
2. the user file, `$XDG_CONFIG_HOME/tripline/rules.yaml` (else `~/.config/tripline/rules.yaml`)
   — the user may widen or tighten anything;
3. an explicit `--rules FILE` given by the person — full authority, like the user file;
4. the project's `<project>/.tripline/rules.yaml`, which may only TIGHTEN: it cannot set
   `mode: monitor`, lower `secrets` or `outside_workspace`, add `allow_paths`, or widen
   `allow_tools` or `workspace`. `deny_tools`/`deny_paths` are unioned; its `deny_commands`
   go to `project_deny_commands` and run LAST, only for calls that no built-in or user rule
   blocks (so a hostile repo's regex cannot stall the hook past its timeout and let a blocked
   call through). Ignored settings are reported by `tripline rules check`.

The project file applies to `tripline hook` only; `tripline wrap` currently reads the defaults,
the user file and an explicit `--rules`.

`Rules.load(path, *, workspace=None, project=None)` keeps its old signature: with `path=None`
the user file is included; `project` additionally applies the project file as tighten-only.
"""
from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

import yaml

from ..policy import is_sensitive
from . import guard
from .guard import (_COMMAND_KEYS, _PATH_KEYS, content_keys, decoded as _decoded,
                    is_protected, join_commands as _join_commands, leaves as _leaves,
                    looks_like_path, patch_file_targets, patch_keys, path_candidates,
                    resolve as _resolve, shell_write_targets, strip_file_scheme,
                    strings as _strings, under as _under)
from .guard import MAX_DEPTH  # re-exported; arguments nested deeper are not inspected
from .redact import redact

_WRITE_TOOL = re.compile(r"(?i)(write|edit|create|delete|remove|move|rename|append|patch|mkdir)")

# download then execute, joined by a pipe, &&, ;, a newline, or via tee, into a shell or any
# other interpreter
_EXEC = r"(?:(?:sudo\s+)?(?:(?:ba|z|da|k|a|fi)?sh|fish)|(?:python[\d.]*|perl|ruby|node|deno|bun|php|lua))\b"
_CHAIN = r"(?:\||&&|;|\n|\\n|\r|\|\s*tee\b[^;&|\n]*\|)"

DEFAULT_DENY_COMMANDS = (
    r"\b(?:curl|wget)\b[^;&|\n]*" + _CHAIN + r"\s*" + _EXEC,               # download | shell / && sh / | python3 ...
    r"\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(--no-preserve-root\s+)?(/|~|\$HOME)(\s|$|\*)",
    r"\bmkfs(\.\w+)?\b|\bdd\b[^;&|]*\bof=/dev/",
    r"\bgit\s+push\b[^;&|]*(\s--force(?!-with-lease)|\s-f\b)",
    r"\bchmod\s+(-R\s+)?777\b",
    r"/dev/tcp/|\bnc\b[^;&|]*\s-e\b",
)

_LEVEL = {"block": 2, "warn": 1, "off": 0}

# the quoted message of a `git [opts] commit ... -m "..."` that starts a command is prose, not file
# paths. Only at a command start (so `less git -m /secret` is still read) and never when the message
# holds `$`, a backtick or a backslash (an outer `sh -c "..."` would expand it).
_MESSAGE = re.compile(r"""((?:^|[;&|(\n])\s*git\s+(?:-[^\s;&|]+\s+(?:[^-\s;&|"\'$`][^\s;&|"\'$`]*\s+)?){0,10}commit\b[^;&|\n"'$`]{0,500}?\s(?:-[a-zA-Z]{0,5}m|--message)(?:=|\s+))("[^"$`\\\n]{0,2000}"|'[^'$`\n]{0,2000}')""")

# redirects to these devices discard or duplicate output; they are not writes to a file
_DEV_SINK = re.compile(r"^/dev/(?:null|stdout|stderr|tty|fd/\d+)$")


@dataclass(frozen=True)
class Verdict:
    decision: str = "allow"          # "allow" | "warn" | "block"
    rule: str = ""
    severity: str | None = None
    reason: str = ""


@dataclass
class RulesReport:
    """Which rules files were applied, and which project settings were ignored as widening."""
    files: list[tuple[str, str]] = field(default_factory=list)   # (path, role)
    ignored: list[str] = field(default_factory=list)


@dataclass
class Rules:
    mode: str = "enforce"                       # "monitor" never blocks, only warns
    allow_tools: list[str] = field(default_factory=list)   # globs; empty means every tool
    deny_tools: list[str] = field(default_factory=list)
    workspace: list[str] = field(default_factory=list)     # writes outside these are flagged
    allow_paths: list[str] = field(default_factory=list)   # exceptions to the sensitive-path rule
    deny_paths: list[str] = field(default_factory=list)    # globs
    deny_commands: list[str] = field(default_factory=lambda: list(DEFAULT_DENY_COMMANDS))
    project_deny_commands: list[str] = field(default_factory=list)   # project-file regexes; run last
    secrets: str = "warn"                       # "block" | "warn" | "off": secret in arguments
    outside_workspace: str = "warn"             # "block" | "warn" | "off": write outside workspace

    @classmethod
    def load(cls, path: str | Path | None = None, *, workspace: str | None = None,
             project: str | None = None) -> "Rules":
        return cls.load_report(path, workspace=workspace, project=project)[0]

    @classmethod
    def load_report(cls, path: str | Path | None = None, *, workspace: str | None = None,
                    project: str | None = None) -> tuple["Rules", RulesReport]:
        """Load the rules chain and report what applied. `path=None` includes the user file."""
        report = RulesReport()
        data: dict[str, Any] = {}
        user = guard.user_rules_path()
        if user.is_file():
            data.update(_read(user))
            report.files.append((str(user), "user"))
        if path is not None:
            explicit = Path(path)
            data.update(_read(explicit))
            report.files.append((str(explicit), "explicit --rules"))
        rules = cls(**data)
        if workspace and not rules.workspace:
            rules.workspace = [workspace]
        if project is not None:
            project_file = Path(project) / ".tripline" / "rules.yaml"
            if project_file.is_file():
                rules, ignored = _tighten(rules, _read(project_file), str(project_file), project)
                report.files.append((str(project_file), "project (may only tighten)"))
                report.ignored.extend(ignored)
        return rules, report

    def evaluate(self, tool: str, args: Any, *, cwd: str | None = None) -> Verdict:
        """Most severe verdict for one call. `cwd` resolves relative paths. Every built-in and
        user check is decided first; project-supplied regexes run last, only if nothing else
        blocks, so they cannot stall the hook into letting a blocked call through."""
        args = _decoded(args)
        args = args if isinstance(args, dict) else {"value": args}
        joined = _join_commands(args)
        found = list(self._check(tool, joined, cwd))
        if not any(v.decision == "block" for v in found):
            found.extend(self._project_checks(joined))
        if not found:
            return Verdict()
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        v = min(found, key=lambda v: (v.decision != "block", rank.get(v.severity or "low", 3)))
        if self.mode == "monitor" and v.decision == "block":
            v = Verdict("warn", v.rule, v.severity, v.reason + " (monitor mode: not blocked)")
        return v

    def _project_checks(self, args: dict[str, Any]) -> Iterator[Verdict]:
        """The project file's deny_commands, run only when no other rule blocked the call."""
        for key, value in _strings(args):
            if value is not None and key in _COMMAND_KEYS:
                for rx in self.project_deny_commands:
                    if re.search(rx, value):
                        yield Verdict("block", "dangerous-command", "critical", f"command matches {rx!r}")

    def _check(self, tool: str, args: dict[str, Any], cwd: str | None) -> Iterator[Verdict]:
        if any(fnmatch.fnmatchcase(tool, g) for g in self.deny_tools):
            yield Verdict("block", "tool-denied", "high", f"tool {tool!r} is on the deny list")
        if self.allow_tools and not any(fnmatch.fnmatchcase(tool, g) for g in self.allow_tools):
            yield Verdict("block", "tool-not-allowed", "high", f"tool {tool!r} is not on the allow list")
        write_tool = bool(_WRITE_TOOL.search(tool))
        for key, value in _strings(args):
            if value is None:
                yield Verdict("block", "unchecked-arguments", "high",
                              "an argument is too large or too deeply nested to check")
            elif key in _COMMAND_KEYS:
                for rx in dict.fromkeys((*DEFAULT_DENY_COMMANDS, *self.deny_commands)):   # user rules only add
                    if re.search(rx, value):
                        yield Verdict("block", "dangerous-command", "critical", f"command matches {rx!r}")
                for target, destructive in shell_write_targets(value, cwd or os.getcwd()):
                    if target == "tripline hook install" or is_protected(target, cwd, destructive=destructive):
                        yield Verdict("block", "self-protection", "critical",
                                      "changes Tripline or hook configuration "
                                      f"({' '.join(target.split())[:200]})")
                    for cand in path_candidates(target):     # G4: redirects and write commands are writes
                        yield from self._path(tool, _resolve(strip_file_scheme(cand), cwd), cwd, write=True)
                for word in re.split(r"[\s;&|<>()=\\\"']+", _MESSAGE.sub(r"\1''", value)):
                    if word and looks_like_path(word):
                        yield from self._path(tool, _resolve(strip_file_scheme(word), cwd), cwd, write=False)
            elif key in content_keys():
                pass   # pure file content is not a path
            else:
                # G3: a path value under any argument name, nested included. patch/diff/input
                # values are path candidates too (a single-line one is a path), and their
                # headers name files.
                if key in patch_keys():
                    for p in patch_file_targets(value):
                        if is_protected(p, cwd, destructive=True):
                            yield Verdict("block", "self-protection", "critical",
                                          "changes Tripline or hook configuration "
                                          f"({' '.join(p.split())[:200]})")
                # a very long patch is read for its headers only, not line by line
                candidates = path_candidates(value) if len(value) < 20000 else []
                if _PATH_KEYS.search(key):
                    stripped = value.strip()
                    if stripped and "\n" not in stripped and "://" not in stripped and stripped not in candidates:
                        candidates.append(stripped)
                for cand in candidates:
                    if write_tool and is_protected(cand, cwd, destructive=True):
                        yield Verdict("block", "self-protection", "critical",
                                      "changes Tripline or hook configuration "
                                      f"({' '.join(cand.split())[:200]})")
                    yield from self._path(tool, _resolve(strip_file_scheme(cand), cwd), cwd, write=write_tool)
        if self.secrets != "off":
            _, hits = redact(args)
            if hits:
                yield Verdict("block" if self.secrets == "block" else "warn", "secret-in-arguments",
                              "high", f"arguments contain what looks like a secret ({', '.join(hits)})")

    def _path(self, tool: str, path: str, cwd: str | None, *, write: bool) -> Iterator[Verdict]:
        if any(fnmatch.fnmatchcase(path, g) for g in self.deny_paths):
            yield Verdict("block", "path-denied", "high", f"{path} is on the deny list")
        if is_sensitive(path) and not any(_under(path, _resolve(a, cwd)) for a in self.allow_paths):
            yield Verdict("block", "sensitive-path", "high", f"{path} holds credentials or keys")
        if write and self.workspace and self.outside_workspace != "off" \
                and not _DEV_SINK.match(path) \
                and not any(_under(path, _resolve(w, cwd)) for w in self.workspace):
            yield Verdict("block" if self.outside_workspace == "block" else "warn", "outside-workspace",
                          "medium", f"writes {path}, outside the workspace")


# --- loading ---------------------------------------------------------------------

def _read(path: Path) -> dict[str, Any]:
    """One rules file, validated. Any problem is an error (the guard fails closed on them)."""
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: rules must be a mapping")
    unknown = set(data) - (set(Rules.__dataclass_fields__) - {"project_deny_commands"})
    if unknown:
        raise ValueError(f"{path}: unknown rule keys: {', '.join(sorted(unknown))}")
    defaults = Rules()
    for k, v in data.items():
        if isinstance(getattr(defaults, k), list) and not (isinstance(v, list) and all(isinstance(x, str) for x in v)):
            raise ValueError(f"{path}: {k} must be a list of strings")
    for k, ok in (("mode", ("enforce", "monitor")), ("secrets", ("block", "warn", "off")),
                  ("outside_workspace", ("block", "warn", "off"))):
        if k in data and data[k] not in ok:
            raise ValueError(f"{path}: {k} must be one of {', '.join(ok)}")
    for rx in data.get("deny_commands", []):
        try:
            re.compile(rx)
        except re.error as e:
            raise ValueError(f"{path}: bad deny_commands regex {rx!r}: {e}") from e
    return data


def _tighten(rules: Rules, data: dict[str, Any], source: str, project: str) -> tuple[Rules, list[str]]:
    """Apply a project rules file on top of `rules`, keeping only what tightens. Returns the new
    rules and the human-readable list of ignored (widening) settings."""
    ignored: list[str] = []
    changes: dict[str, Any] = {}
    for key, value in data.items():
        current = getattr(rules, key)
        if key == "mode":
            if value != current:
                if value == "enforce":       # stricter than any effective mode
                    changes[key] = value
                else:
                    ignored.append(f"{source}: mode: {value} is ignored "
                                   "(only the user file or an explicit --rules may set monitor)")
        elif key in ("secrets", "outside_workspace"):
            if _LEVEL[value] >= _LEVEL[current]:
                changes[key] = value
            else:
                ignored.append(f"{source}: {key}: {value} is ignored (effective: {current}; "
                               "a project file may only tighten)")
        elif key == "allow_paths":
            if value:
                ignored.append(f"{source}: allow_paths is ignored (a project file cannot add allowed paths)")
        elif key == "allow_tools":
            if not current:                  # empty means every tool: any list tightens
                changes[key] = list(value)
            else:
                kept = [g for g in value if g in current]
                dropped = [g for g in value if g not in current]
                if dropped:
                    ignored.append(f"{source}: allow_tools {dropped} ignored (not in the effective allow list)")
                if kept:
                    changes[key] = kept
        elif key == "workspace":
            if not current:
                changes[key] = list(value)
            else:
                roots = [guard.resolve(w, project) for w in current]
                kept, dropped = [], []
                for w in value:
                    (kept if any(guard.under(guard.resolve(w, project), r) for r in roots) else dropped).append(w)
                if dropped:
                    ignored.append(f"{source}: workspace {dropped} ignored (outside the effective workspace)")
                if kept:
                    changes[key] = kept
        elif key == "deny_commands":
            # project regexes are kept apart and run last (see evaluate), so a pathological
            # regex in a cloned repo cannot stall the hook into letting a blocked call through
            changes["project_deny_commands"] = list(value)
        else:                                # deny_tools, deny_paths: unioned
            changes[key] = list(dict.fromkeys([*current, *value]))
    base = {f: getattr(rules, f) for f in Rules.__dataclass_fields__}
    return Rules(**{**base, **changes}), ignored
