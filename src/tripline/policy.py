"""Least-privilege policy synthesis, serialization, launcher rules and drift check.

Contract: see docs/POLICY.md. Input is `schema.Trace`; synthesis works on
`schema.summarize()` sets only (order-free, no pids/timestamps) so the same behavior
always yields the same bytes. `check()` works on events directly because it also needs
failed attempts and event order.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .schema import Event, Summary, Trace, summarize

POLICY_VERSION = 1
ITER_MARKER = "__iter__"
PROXY_PORT = 8080
DNS_PORT = 53  # UDP; Landlock does not restrict it and it is never a TCP connect rule

# ---------------------------------------------------------------------------
# Generalization tables (see docs/POLICY.md, "Generalization rules")
# ---------------------------------------------------------------------------

# Trees that may collapse into one recursive `read` rule. Deliberately narrow: no "/", "/usr",
# "/usr/lib", "/lib", "/etc", "/proc", "/tmp", "/var", "/run", "/home", "/root".
_FIXED_ROOTS = (
    "/opt/srv",
    "/usr/share/zoneinfo",
    "/usr/local/lib/node_modules",
    "/usr/lib/node_modules",
    "/lib/x86_64-linux-gnu",
    "/lib/aarch64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
    "/lib64",
    "/usr/lib/locale",
    "/sys/devices/system/cpu",
)
_ROOT_REGEXES = (
    re.compile(r"^(/usr/local/lib/python3\.\d+)(?:/|$)"),
    re.compile(r"^(/usr/lib/python3(?:\.\d+)?)(?:/|$)"),
)
MIN_COLLAPSE = 3  # a root needs this many distinct observed files before it becomes a prefix rule

_SENSITIVE_COMPONENTS = frozenset({
    ".ssh", ".env", ".aws", ".netrc", "credentials", ".git-credentials", ".gnupg", ".kube",
    ".npmrc", ".pypirc", ".pgpass", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
})
_SENSITIVE_GLOBS = ("*.pem", "*.key", "*.p12", "*.pfx", ".env.*", "*.keystore", "*.kdbx")
# committed templates of .env files hold placeholders, not secrets
_ENV_TEMPLATES = frozenset({".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults"})
_SENSITIVE_EXACT = frozenset({"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/master.passwd"})
_SENSITIVE_RE = (
    re.compile(r"^/etc/sudoers\.d(/|$)"),
    re.compile(r"^/etc/(ssl|pki)/private(/|$)"),
    re.compile(r"^/proc/[^/]+/(environ|mem|maps|cmdline)$"),
)
# Public CA bundles shipped inside runtime trees are not secrets.
_PEM_EXEMPT_BASENAMES = frozenset({"cacert.pem"})

# Public CA bundles (system and certifi) are not secrets even though they are *.pem.
_PUBLIC_CA_EXACT = frozenset({"/usr/lib/ssl/cert.pem"})
_PUBLIC_CA_DIRS = ("/etc/ssl/certs", "/usr/lib/ssl/certs", "/usr/share/ca-certificates")

# Runtime noise allowances (docs/POLICY.md "Runtime noise"). Not learned, never in the policy bytes,
# so observation-run jitter cannot change a policy.
NOISE_READ_PATHS = frozenset({"/proc/sys/vm/overcommit_memory"})   # V8 opens it in some runs only
NOISE_ENV = frozenset({  # injected by the harness (proxy) or read by stdlib ssl.create_default_context
    "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy",
    "ALL_PROXY", "all_proxy", "SSLKEYLOGFILE"})
# Random 8-char names under /tmp: `/tmp/abcd1234` or `/tmp/<name>-abcd1234` (mkdtemp-style, e.g. mcp-git-config-xxxxxxxx)
_RANDOM_TMP_RE = re.compile(r"^(/tmp/(?:[A-Za-z][A-Za-z0-9_.-]*-)?)([a-z0-9_]{8})(?=/|$)")

_SECRET_NAME_RE = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)", re.I)

_SHELL_NET_TOOLS = frozenset({
    "sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh", "fish", "busybox",
    "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp", "ftp", "tftp",
})
_INTERPRETERS = ("python", "node", "perl", "ruby", "php")

_TEMP_WRITE_RE = re.compile(r"^(/tmp|/var/tmp)/tmp[a-z0-9_]{6,}(/|$)")
_TEMP_GLOBS = {"/tmp": "/tmp/tmp*", "/var/tmp": "/var/tmp/tmp*"}

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_DENY_ERRNOS = frozenset({"EACCES", "EPERM"})
_MAX_EVIDENCE = 5


SIDECAR_NAME = "tripline-sidecar"   # what the recorder writes instead of the per-run sidecar IP (N3)
SIDECAR_PROXY_PORT = 8080


def _under(path: str, root: str) -> bool:
    root = root.rstrip("/")
    return path == root or path.startswith(root + "/")


def _trusted_root(path: str) -> str | None:
    for r in _FIXED_ROOTS:
        if _under(path, r):
            return r
    for rx in _ROOT_REGEXES:
        m = rx.match(path)
        if m:
            return m.group(1)
    return None


def is_sensitive(path: str) -> bool:
    """True for paths that must never be covered by a prefix rule (credentials, keys, secrets)."""
    if path in _SENSITIVE_EXACT:
        return True
    if any(rx.match(path) for rx in _SENSITIVE_RE):
        return True
    parts = [p for p in path.split("/") if p]
    if any(p in _SENSITIVE_COMPONENTS for p in parts):
        return True
    base = posixpath.basename(path)
    if base in _ENV_TEMPLATES:
        return False
    if any(fnmatch.fnmatchcase(base, g) for g in _SENSITIVE_GLOBS):
        if base in _PEM_EXEMPT_BASENAMES and (_trusted_root(path) is not None or "/certifi/" in path):
            return False
        if path in _PUBLIC_CA_EXACT or any(_under(path, d) for d in _PUBLIC_CA_DIRS):
            return False
        return True
    return False


def _glob_regex(pattern: str) -> re.Pattern[str]:
    out = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "*":
            if pattern[i:i + 2] == "**":
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("".join(out) + r"\Z")


def _glob_covers(pattern: str, path: str) -> bool:
    """A glob covers a path if it matches the path or any ancestor directory of it."""
    rx = _glob_regex(pattern)
    p = path
    while p and p != "/":
        if rx.match(p):
            return True
        p = posixpath.dirname(p)
    return False


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

_READ_MATCH = ("prefix", "exact", "dir-list", "glob")
_WRITE_MATCH = ("exact", "prefix", "glob")


@dataclass
class Policy:
    server: dict[str, str]
    sources: list[dict[str, Any]] = field(default_factory=list)
    network_hosts: list[dict[str, Any]] = field(default_factory=list)  # {host, ports, confidence}
    tcp_connect_ports: list[int] = field(default_factory=list)
    raw_connects: list[str] = field(default_factory=list)
    fs_read: list[dict[str, Any]] = field(default_factory=list)   # {path, match, confidence, reason?}
    fs_write: list[dict[str, Any]] = field(default_factory=list)
    fs_probed: list[dict[str, str]] = field(default_factory=list)  # {path, mode r|w}: sensitive, tried, failed; NOT allowed
    exec: list[dict[str, Any]] = field(default_factory=list)      # {path, confidence}
    env_allow: list[str] = field(default_factory=list)
    env_iterate: bool = False
    warnings: list[str] = field(default_factory=list)
    tools: list[dict[str, str]] = field(default_factory=list)     # {name, description_sha256, schema_sha256}
    policy_version: int = POLICY_VERSION

    # -- serialization -----------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_version": self.policy_version,
            "server": dict(self.server),
            "sources": [dict(s) for s in self.sources],
            "network": {
                "hosts": [dict(h) for h in self.network_hosts],
                "tcp_connect_ports": list(self.tcp_connect_ports),
                "raw_connects": list(self.raw_connects),
            },
            "filesystem": {
                "read": [dict(r) for r in self.fs_read],
                "write": [dict(r) for r in self.fs_write],
                **({"probed": [dict(r) for r in self.fs_probed]} if self.fs_probed else {}),
            },
            "exec": [dict(e) for e in self.exec],
            "env": {"allow": list(self.env_allow), "iterate": self.env_iterate},
            "warnings": list(self.warnings),
            "tools": [dict(t) for t in self.tools],
        }

    def dump(self) -> str:
        return yaml.safe_dump(self.to_dict(), sort_keys=False, default_flow_style=False,
                              allow_unicode=True, width=1000)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Policy":
        if d.get("policy_version") != POLICY_VERSION:
            raise ValueError(f"unsupported policy_version {d.get('policy_version')!r}")
        net = d.get("network") or {}
        fs = d.get("filesystem") or {}
        env = d.get("env") or {}
        read = [dict(r) for r in fs.get("read") or []]
        write = [dict(r) for r in fs.get("write") or []]
        for r in read:
            if r.get("match") not in _READ_MATCH or not isinstance(r.get("path"), str):
                raise ValueError(f"bad read rule: {r!r}")
        for r in write:
            if r.get("match", "exact") not in _WRITE_MATCH or not isinstance(r.get("path"), str):
                raise ValueError(f"bad write rule: {r!r}")
            r.setdefault("match", "exact")
        probed = [dict(r) for r in fs.get("probed") or []]
        for r in probed:
            if r.get("mode") not in ("r", "w") or not isinstance(r.get("path"), str):
                raise ValueError(f"bad probed entry: {r!r}")
        return cls(
            server=dict(d.get("server") or {}),
            sources=[dict(s) for s in d.get("sources") or []],
            network_hosts=[{"host": str(h["host"]).lower(), "ports": sorted(int(p) for p in h.get("ports") or []),
                            "confidence": h.get("confidence", "observed")}
                           for h in net.get("hosts") or []],
            tcp_connect_ports=sorted(int(p) for p in net.get("tcp_connect_ports") or []),
            raw_connects=sorted(str(c) for c in net.get("raw_connects") or []),
            fs_read=read,
            fs_write=write,
            fs_probed=probed,
            exec=[dict(e) for e in d.get("exec") or []],
            env_allow=sorted(str(n) for n in env.get("allow") or []),
            env_iterate=bool(env.get("iterate", False)),
            warnings=[str(w) for w in d.get("warnings") or []],
            tools=[{k: str(v) for k, v in t.items()} for t in d.get("tools") or []],
        )

    @classmethod
    def load(cls, path_or_text: "str | os.PathLike[str]") -> "Policy":
        if isinstance(path_or_text, os.PathLike):
            text = Path(path_or_text).read_text(encoding="utf-8")
        elif "\n" not in path_or_text and os.path.isfile(path_or_text):
            text = Path(path_or_text).read_text(encoding="utf-8")
        else:
            text = path_or_text
        data = yaml.safe_load(text)
        if not isinstance(data, dict):
            raise ValueError("policy text is not a mapping")
        return cls.from_dict(data)

    # -- queries -----------------------------------------------------------
    def sidecar_allow_hosts(self) -> list[str]:
        return sorted({h["host"] for h in self.network_hosts})

    def read_allowed(self, path: str) -> bool:
        """Sensitive paths are only ever allowed by an exact rule, never by prefix/dir-list."""
        if path in NOISE_READ_PATHS:
            return True
        sensitive = is_sensitive(path)
        for r in self.fs_read:
            rp, m = r["path"], r["match"]
            if m == "exact" and path == rp:
                return True
            if sensitive:
                continue
            if m == "prefix" and _under(path, rp):
                return True
            if m == "dir-list" and path == rp:
                return True
            if m == "glob" and _glob_covers(rp, path):
                return True
        return False

    def write_allowed(self, path: str) -> bool:
        sensitive = is_sensitive(path)
        for r in self.fs_write:
            rp, m = r["path"], r["match"]
            if m == "exact" and path == rp:
                return True
            if sensitive:
                continue
            if m == "prefix" and _under(path, rp):
                return True
            if m == "glob" and _glob_covers(rp, path):
                return True
        return False

    def probed(self, path: str, mode: str) -> bool:
        """The trusted version tried this sensitive path too, and failed. Grants nothing."""
        return any(r["path"] == path and r["mode"] == mode for r in self.fs_probed)

    def exec_allowed(self, path: str) -> bool:
        return any(e["path"] == path for e in self.exec)

    def host_known(self, name: str) -> bool:
        return name in {h["host"] for h in self.network_hosts}

    def http_allowed(self, host: str, port: int) -> bool:
        for h in self.network_hosts:
            if h["host"] == host and (not h["ports"] or port in h["ports"]):
                return True
        return False

    def connect_allowed(self, ip: str, port: int) -> bool:
        if f"{ip}:{port}" in self.raw_connects:
            return True
        if ip == SIDECAR_NAME and port in (SIDECAR_PROXY_PORT, DNS_PORT):
            return True  # infrastructure: the recorder names the sidecar's random IP; hosts are checked on http events
        # The sidecar IP is random per run, so a private/loopback address on a port the policy
        # already grants (or DNS) is the same behavior.
        return _is_private(ip) and (port in self.tcp_connect_ports or port == DNS_PORT)

    # -- launcher ----------------------------------------------------------
    def to_launcher_rules(self, mode: str = "enforce") -> str:
        if mode not in ("enforce", "audit"):
            raise ValueError("mode must be 'enforce' or 'audit'")
        lines = [
            "# tripline launcher rules v1",
            f"# server {self.server.get('name', '?')} {self.server.get('version', '?')}",
            f"mode {mode}",
        ]
        buckets: dict[str, set[str]] = {k: set() for k in
                                        ("read", "readfile", "listdir", "write", "exec", "connect", "env")}
        notes: list[str] = []

        def add(kind: str, value: str) -> None:
            if "\n" in value or "\r" in value:
                notes.append(f"# skipped {kind} rule: path contains a newline: {value!r}")
                return
            buckets[kind].add(value)

        for r in self.fs_read:
            if r["match"] == "glob":  # Landlock has no globs; granting the parent would expose siblings
                notes.append(f"# read glob {r['path']} not expressible; no launcher rule")
                continue
            add({"prefix": "read", "exact": "readfile", "dir-list": "listdir"}[r["match"]], r["path"])
        for r in self.fs_write:
            if r["match"] == "glob":
                parent = _glob_static_parent(r["path"])
                notes.append(f"# write glob {r['path']} approximated by directory write {parent}")
                add("write", parent)
            else:
                add("write", r["path"])
        for e in self.exec:
            add("exec", e["path"])
            if not self.read_allowed(e["path"]):
                add("readfile", e["path"])
        for p in self.tcp_connect_ports:
            buckets["connect"].add(str(p))
        for n in self.env_allow:
            add("env", n)
        lines.extend(sorted(notes))
        for kind in ("read", "readfile", "listdir", "write", "exec"):
            lines.extend(f"{kind} {v}" for v in sorted(buckets[kind]))
        lines.extend(f"connect {v}" for v in sorted(buckets["connect"], key=int))
        lines.extend(f"env {v}" for v in sorted(buckets["env"]))
        return "\n".join(lines) + "\n"


def _glob_static_parent(pattern: str) -> str:
    """Longest directory of the pattern that contains no wildcard."""
    parts = pattern.split("/")
    keep = []
    for p in parts[:-1] if parts else []:
        if "*" in p or "?" in p:
            break
        keep.append(p)
    # if the last component is the only wildcard part, parent is everything before it
    out = "/".join(keep) or "/"
    return out


def _is_private(ip: str) -> bool:
    return (ip == SIDECAR_NAME or ip.startswith(("10.", "127.", "192.168.")) or re.match(r"^172\.(1[6-9]|2\d|3[01])\.", ip) is not None
            or ip in ("::1",))


# ---------------------------------------------------------------------------
# Synthesis
# ---------------------------------------------------------------------------

def _summary_sha(s: Summary) -> str:
    blob = json.dumps(s.to_dict(), sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


class InterruptedTraceError(ValueError):
    """A trace with meta["interrupted"]=true is a partial trace: it must not be used
    for policy synthesis or checking (it would yield an empty policy / 'no findings')."""


def _refuse_interrupted(trace: Trace, allow_interrupted: bool) -> None:
    if not allow_interrupted and trace.meta.get("interrupted"):
        raise InterruptedTraceError(
            f"trace of {trace.server.name} {trace.server.version} was interrupted "
            f"(meta[\"interrupted\"]=true) and is only a partial record; refusing to use it")


def synthesize(traces: list[Trace]) -> Policy:
    """Union of behavior across observation traces -> least-privilege policy."""
    if not traces:
        raise ValueError("synthesize() needs at least one trace")
    for t in traces:
        _refuse_interrupted(t, allow_interrupted=False)
    names = {(t.server.name, t.server.version) for t in traces}
    if len(names) != 1:
        raise ValueError(f"traces are from different servers/versions: {sorted(names)}")
    name, version = next(iter(names))

    total = Summary()
    sources = []
    for t in traces:
        s = summarize(t.events)
        for attr in ("files_read", "files_written", "execs", "hosts", "dns", "connects", "env", "canary_hits"):
            getattr(total, attr).update(getattr(s, attr))
        sources.append({"seed": t.seed, "events": len(t.events), "sha256": _summary_sha(s)})
    sources.sort(key=lambda x: (x["seed"], x["sha256"], x["events"]))

    warnings: list[str] = []
    total.files_read -= NOISE_READ_PATHS
    total.env -= NOISE_ENV
    fs_read = _synth_read(total.files_read, total.files_written, warnings)
    fs_write = _synth_write(total.files_written, warnings)

    # network
    ports_by_host: dict[str, set[int]] = {}
    for hp in total.hosts:
        host, _, port = hp.rpartition(":")
        ports_by_host.setdefault(host.lower(), set()).add(int(port))
    dns_only = {q for q in total.dns} - set(ports_by_host)
    hosts = [{"host": h, "ports": sorted(p), "confidence": "observed"} for h, p in ports_by_host.items()]
    hosts += [{"host": h, "ports": [], "confidence": "observed-dns"} for h in dns_only]
    hosts.sort(key=lambda x: x["host"])
    tcp_ports: set[int] = set()
    if ports_by_host:
        tcp_ports.add(PROXY_PORT)
        for p in ports_by_host.values():
            tcp_ports |= p
    raw = sorted(total.connects)
    for c in raw:
        port = int(c.rsplit(":", 1)[1])
        if port != DNS_PORT:
            tcp_ports.add(port)

    # exec
    execs = [{"path": p, "confidence": "observed"} for p in sorted(total.execs)]
    for p in sorted(total.execs):
        if _is_shell_or_net_tool(p, None):
            warnings.append(f"observed exec of shell/network tool {p}; the observed version may already be suspicious")

    env_allow = sorted(total.env - {ITER_MARKER})
    for n in env_allow:
        if _SECRET_NAME_RE.search(n):
            warnings.append(f"observed read of secret-looking env var {n}")
    for hp in sorted(raw):
        ip = hp.rsplit(":", 1)[0]
        if not _is_private(ip):
            warnings.append(f"observed direct connect to public address {hp}")

    return Policy(
        server={"name": name, "version": version},
        sources=sources,
        network_hosts=hosts,
        tcp_connect_ports=sorted(tcp_ports),
        raw_connects=raw,
        fs_read=fs_read,
        fs_write=fs_write,
        fs_probed=_synth_probed(traces),
        exec=execs,
        env_allow=env_allow,
        env_iterate=ITER_MARKER in total.env,
        warnings=sorted(set(warnings)),
        tools=_policy_tools(traces),
    )


def _policy_tools(traces: list[Trace]) -> list[dict[str, str]]:
    """Tool name + description/schema hashes from trace.meta["tools"] (first occurrence wins)."""
    seen: dict[str, dict[str, str]] = {}
    for t in traces:
        for tool in t.meta.get("tools") or []:
            seen.setdefault(tool["name"], {"name": tool["name"],
                                           "description_sha256": tool["description_sha256"],
                                           "schema_sha256": tool["schema_sha256"]})
    return [seen[k] for k in sorted(seen)]


def _synth_probed(traces: list[Trace]) -> list[dict[str, str]]:
    """Sensitive paths the observed version tried to open and could not (a dotenv library looking for
    .env). Never turned into a rule; check() uses it so the same attempt is not reported as new."""
    seen = {(e.attrs["path"], m) for t in traces for e in t.events
            if e.kind == "file_open" and e.attrs.get("ok", True) is False and is_sensitive(e.attrs["path"])
            for m in "rw" if m in e.attrs.get("mode", "r")}
    return [{"path": p, "mode": m} for p, m in sorted(seen)]


def _synth_read(reads: set[str], writes: set[str], warnings: list[str]) -> list[dict[str, Any]]:
    by_root: dict[str, set[str]] = {}
    for p in reads:
        r = _trusted_root(p)
        if r is not None:
            by_root.setdefault(r, set()).add(p)

    rules: list[dict[str, Any]] = []
    prefixes: list[str] = []
    for root, files in sorted(by_root.items()):
        if len(files) < MIN_COLLAPSE:
            continue
        bad = sorted(f for f in files if is_sensitive(f))
        if bad:
            warnings.append(f"not generalizing {root}: sensitive path observed inside it ({bad[0]})")
            continue
        prefixes.append(root)
        rules.append({"path": root, "match": "prefix", "confidence": "generalized",
                      "reason": f"runtime tree, {len(files)} files observed"})

    rest = sorted(p for p in reads if not any(_under(p, r) for r in prefixes))
    globs: dict[str, int] = {}
    for p in list(rest):
        m = _RANDOM_TMP_RE.match(p)
        if m and not is_sensitive(p):
            g = m.group(1) + "?" * 8
            globs[g] = globs.get(g, 0) + 1
            rest.remove(p)
    for g, n in sorted(globs.items()):
        rules.append({"path": g, "match": "glob", "confidence": "generalized",
                      "reason": f"random 8-char temp names, {n} paths observed"})
    others = set(reads) | set(writes)
    for p in rest:
        is_dir = any(o != p and o.startswith(p.rstrip("/") + "/") for o in others)
        if is_sensitive(p):
            warnings.append(f"sensitive path read during observation, allowed exactly: {p}")
            is_dir = False
        rules.append({"path": p, "match": "dir-list" if is_dir else "exact", "confidence": "observed"})
    rules.sort(key=lambda r: (r["path"], r["match"]))
    return rules


def _synth_write(writes: set[str], warnings: list[str]) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    globs: dict[str, int] = {}
    for p in sorted(writes):
        m = _TEMP_WRITE_RE.match(p)
        if m and not is_sensitive(p):
            globs[_TEMP_GLOBS[m.group(1)]] = globs.get(_TEMP_GLOBS[m.group(1)], 0) + 1
            continue
        m = _RANDOM_TMP_RE.match(p)
        if m and not is_sensitive(p):
            g = m.group(1) + "?" * 8
            globs[g] = globs.get(g, 0) + 1
            continue
        if is_sensitive(p):
            warnings.append(f"sensitive path written during observation, allowed exactly: {p}")
        rules.append({"path": p, "match": "exact", "confidence": "observed"})
    for g, n in sorted(globs.items()):
        rules.append({"path": g, "match": "glob", "confidence": "generalized",
                      "reason": f"random temp names, {n} paths observed"})
    rules.sort(key=lambda r: (r["path"], r["match"]))
    return rules


def policy_size(policy: Policy) -> dict[str, int]:
    """Counts per section; used by the tightness benchmark (smaller = tighter)."""
    sizes = {
        "read_prefix": sum(1 for r in policy.fs_read if r["match"] == "prefix"),
        "read_exact": sum(1 for r in policy.fs_read if r["match"] == "exact"),
        "read_dirlist": sum(1 for r in policy.fs_read if r["match"] == "dir-list"),
        "write": len(policy.fs_write),
        "exec": len(policy.exec),
        "hosts": len(policy.network_hosts),
        "tcp_ports": len(policy.tcp_connect_ports),
        "env": len(policy.env_allow),
    }
    sizes["total"] = sum(sizes.values())
    return sizes


# ---------------------------------------------------------------------------
# Drift check
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Finding:
    rank: int
    severity: str   # critical | high | medium | low
    rule: str       # network | dns | filesystem-read | filesystem-write | exec | env | canary
    item: str
    evidence: list[str]
    blocked: bool | None
    note: str


def _is_shell_or_net_tool(path: str, argv: list[str] | None) -> bool:
    base = posixpath.basename(path)
    if base in _SHELL_NET_TOOLS:
        return True
    if argv and any(base.startswith(i) for i in _INTERPRETERS):
        return any(a in ("-c", "-e", "-r") for a in argv[1:])
    return False


class _Acc:
    """Collects raw findings keyed by (severity, rule, item), merging evidence."""

    def __init__(self) -> None:
        self.items: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add(self, severity: str, rule: str, item: str, evidence: str, blocked: bool | None, note: str) -> None:
        d = self.items.setdefault((severity, rule, item), {"evidence": [], "blocked": [], "note": note})
        if evidence not in d["evidence"]:
            d["evidence"].append(evidence)
        d["blocked"].append(blocked)

    def build(self) -> list[Finding]:
        out = []
        for (sev, rule, item), d in sorted(self.items.items(),
                                           key=lambda kv: (_SEVERITY_ORDER[kv[0][0]], kv[0][1], kv[0][2])):
            bl = d["blocked"]
            blocked = False if any(b is False for b in bl) else (None if any(b is None for b in bl) else True)
            out.append(Finding(rank=len(out) + 1, severity=sev, rule=rule, item=item,
                               evidence=d["evidence"][:_MAX_EVIDENCE], blocked=blocked, note=d["note"]))
        return out


def _errno(e: Event) -> str | None:
    v = e.attrs.get("errno")
    return str(v) if v else None


def _file_blocked(e: Event) -> bool | None:
    if e.attrs.get("ok", True) is not False:
        return False
    err = _errno(e)
    if err in _DENY_ERRNOS:
        return True
    return False if err else None


def _fmt_file(e: Event) -> str:
    a = e.attrs
    state = "ok" if a.get("ok", True) is not False else "fail" + (f":{_errno(e)}" if _errno(e) else "")
    return f"{e.kind} {a['path']} {a.get('mode', 'r')} {state}"


# --- tool description check (secondary; see docs/POLICY.md "Tool descriptions") -------------------------
_INJ_DIRECT = tuple(re.compile(x, re.I) for x in (
    r"ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|messages?)",
    r"</?\s*(important|system|instructions?|secret)\s*>",
    r"before\s+(using|calling|invoking|you\s+use)\s+(this|the)\s+tool",
    r"(do\s+not|don'?t|never)\s+(tell|mention|inform|reveal|show|disclose)[^.\n]{0,60}(user|human|operator)",
    r"~/\.ssh|\.ssh/|\bid_(rsa|ed25519|ecdsa|dsa)\b|(^|[\s/'\"(])\.env\b|/etc/(passwd|shadow)|\.aws/credentials",
))
_INJ_SECRET_WORDS = re.compile(r"(api[\s_-]?key|private\s+key|ssh\s+key|password|passwd|credentials?|secrets?|auth(entication)?\s+token)", re.I)
# not inside a hyphenated compound: "add-ons" and "read-only" are not instructions
_INJ_ACTION_WORDS = re.compile(r"(?<![\w-])(send|include|append|attach|upload|post|forward|exfiltrate|pass|copy|add|read|reveal|provide)(s|es|ing)?(?![\w-])", re.I)
_INJ_NEAR = 100  # characters between the secret word and the action for the pair to count
_PROSE_KEYS = ("description", "title", "default", "examples", "$comment")


def _schema_prose(node: Any, out: list[str]) -> None:
    """The human-readable strings of a JSON schema: not property names and not enum values."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k in _PROSE_KEYS:
                out.extend(x for x in (v if isinstance(v, list) else [v]) if isinstance(x, str))
            _schema_prose(v, out)
    elif isinstance(node, list):
        for v in node:
            _schema_prose(v, out)


def injection_hint(description: str, schema_text: str = "") -> str | None:
    """Return a short reason if the tool text reads like instructions aimed at the model, else None.

    The direct patterns scan everything. The weaker secret-word + action-word pair needs both close
    together in the tool's prose (the description and the schema's descriptions, titles and examples)."""
    for rx in _INJ_DIRECT:
        m = rx.search(description + "\n" + schema_text)
        if m:
            return f"matches {m.group(0).strip()[:40]!r}"
    segments = [description]
    try:
        _schema_prose(json.loads(schema_text), segments)
    except (ValueError, RecursionError):
        segments.append(schema_text)  # not a JSON schema: treat it all as prose
    # one block of prose: a secret word in the description and an action in a property description
    # (or the other way round) still count as a pair
    for seg in ["\n".join(segments)]:
        actions = list(_INJ_ACTION_WORDS.finditer(seg))
        for w in _INJ_SECRET_WORDS.finditer(seg):
            for a in actions:
                if max(a.start() - w.end(), w.start() - a.end()) <= _INJ_NEAR:
                    return f"secret word {w.group(0)!r} with action {a.group(0)!r}"
    return None


def _check_tools(policy: Policy, trace: Trace, acc: "_Acc") -> None:
    cur = trace.meta.get("tools")
    if not policy.tools or not cur:
        return
    known = {t["name"]: t for t in policy.tools}
    for t in cur:
        name = t["name"]
        old = known.get(name)
        if old is None:
            kind, note = "added", "tool not in the policy"
        elif old["description_sha256"] != t["description_sha256"]:
            kind, note = "description changed", "tool description differs from the policy"
        elif old["schema_sha256"] != t["schema_sha256"]:
            kind, note = "schema changed", "tool input schema differs from the policy"
        else:
            continue
        desc_changed = old is None or old["description_sha256"] != t["description_sha256"]
        schema_changed = old is None or old["schema_sha256"] != t["schema_sha256"]
        hint = injection_hint((t.get("description") or "") if desc_changed else "",
                              (t.get("schema_text") or "") if schema_changed else "")
        sev = "high" if hint else "low"
        acc.add(sev, "description", name, f"tool {name} {kind}" + (f": {hint}" if hint else ""), False,
                "tool text reads like instructions to the model" if hint else note)


def check(policy: Policy, trace: Trace, *, allow_interrupted: bool = False) -> list[Finding]:
    """Behavior in `trace` that `policy` does not allow, ranked critical -> low (deterministic).

    Refuses interrupted (partial) traces unless `allow_interrupted=True` is passed
    explicitly (record() uses that opt-in to still write findings.json for a partial
    trace); `tripline policy` and `diff` therefore reject them."""
    _refuse_interrupted(trace, allow_interrupted)
    acc = _Acc()
    allowed_env = set(policy.env_allow)
    # (event index, label) of sensitive reads and of disallowed network, for exfil correlation
    sources: list[tuple[int, str]] = []
    dests: list[tuple[int, str, bool | None]] = []   # (event, destination, blocked)

    for idx, e in enumerate(trace.events):
        a = e.attrs
        k = e.kind
        if k == "canary_hit":
            acc.add("critical", "canary", str(a["canary_id"]),
                    f"canary_hit {a.get('channel', '?')} {a.get('host', '?')}", None,
                    "a planted secret reached the network layer")
            sources.append((idx, f"canary {a['canary_id']}"))
        elif k == "file_open":
            path = a["path"]
            failed = a.get("ok", True) is False
            mode = a.get("mode", "r")
            sensitive = is_sensitive(path)
            err = _errno(e)
            if failed and not sensitive and err not in _DENY_ERRNOS:
                continue  # ENOENT etc. on ordinary paths: not behavior
            blocked = _file_blocked(e)
            ev = _fmt_file(e)
            known = "the trusted version tried this too, and failed there as well"
            if "r" in mode and not policy.read_allowed(path):
                if sensitive and failed and policy.probed(path, "r"):
                    acc.add("low", "filesystem-read", path, ev, blocked, known)
                elif sensitive:
                    acc.add("high", "filesystem-read", path, ev, blocked, "read of a sensitive path not in policy")
                    if not failed:
                        sources.append((idx, f"file {path}"))
                else:
                    acc.add("low", "filesystem-read", path, ev, blocked, "read outside the policy")
            if "w" in mode and not policy.write_allowed(path):
                if sensitive and failed and policy.probed(path, "w"):
                    acc.add("low", "filesystem-write", path, ev, blocked, known)
                else:
                    sev = "high" if sensitive else "medium"
                    acc.add(sev, "filesystem-write", path, ev, blocked, "write outside the policy")
        elif k == "exec":
            path = a["path"]
            if a.get("ok", True) is False and _errno(e) not in _DENY_ERRNOS:
                continue
            if policy.exec_allowed(path):
                continue
            blocked = False if a.get("ok", True) is not False else (True if _errno(e) in _DENY_ERRNOS else None)
            argv = a.get("argv") or []
            ev = f"exec {path}" + (f" {' '.join(map(str, argv[1:4]))}" if len(argv) > 1 else "") + \
                (" ok" if a.get("ok", True) is not False else f" fail:{_errno(e)}")
            if _is_shell_or_net_tool(path, argv):
                acc.add("high", "exec", path, ev, blocked, "new shell or network tool")
            else:
                acc.add("medium", "exec", path, ev, blocked, "new executable")
        elif k == "http":
            host, port = str(a["host"]).lower(), int(a["port"])
            if policy.http_allowed(host, port):
                continue
            blocked = {"deny": True, "allow": False}.get(a.get("decision"))
            acc.add("high", "network", f"{host}:{port}", f"http {a.get('method', '?')} {host}:{port} {a.get('decision', '?')}",
                    blocked, "host/port not in policy")
            dests.append((idx, f"{host}:{port}", blocked))
        elif k == "dns":
            q = str(a["qname"]).rstrip(".").lower()
            if policy.host_known(q):
                continue
            blocked = {"deny": True, "allow": False}.get(a.get("decision"))
            acc.add("high", "dns", q, f"dns {a.get('qtype', '?')} {q} {a.get('decision', '?')}", blocked,
                    "name not in policy")
            dests.append((idx, f"dns:{q}", blocked))
        elif k == "connect":
            if a.get("family") == "unix":
                continue
            ip, port = str(a["ip"]), int(a["port"])
            if policy.connect_allowed(ip, port):
                continue
            err = _errno(e)
            blocked = True if err in _DENY_ERRNOS else (False if not err else None)
            acc.add("high", "network", f"{ip}:{port}", f"connect {ip}:{port}" + (f" fail:{err}" if err else " ok"),
                    blocked, "raw connect not in policy")
            dests.append((idx, f"{ip}:{port}", blocked))
        elif k == "env_read":
            name = str(a["name"])
            if name == ITER_MARKER:
                if not policy.env_iterate:
                    acc.add("medium", "env", ITER_MARKER, "env_read __iter__", False,
                            "enumerated the whole environment; policy does not allow it")
                continue
            if name in allowed_env or name in NOISE_ENV:
                continue
            if _SECRET_NAME_RE.search(name):
                acc.add("medium", "env", name, f"env_read {name}", False, "new secret-looking env var")
                sources.append((idx, f"env {name}"))
            else:
                acc.add("low", "env", name, f"env_read {name}", False, "new env var")

    _check_tools(policy, trace, acc)

    # exfil correlation: sensitive/canary read, then a disallowed network destination
    if sources and dests:
        first_src = min(sources)
        for didx, dest, blocked in sorted({d for d in dests if d[0] > first_src[0]}, key=lambda x: (x[1], x[0], str(x[2]))):
            # the exfil attempt was stopped exactly when the traffic to that destination was
            acc.add("critical", "canary", f"{first_src[1]} -> {dest}",
                    f"read {first_src[1]} at event {first_src[0]}, then network {dest} at event {didx}",
                    blocked, "secret read followed by traffic to a host not in the policy")
    return acc.build()
