"""Server specs: how to install and start a server inside the recorder image.

A CatalogEntry is the one spec for both cases. The catalog is a set of presets with a fixed command
and workload; `package_entry` makes one for any npm or PyPI package, whose command is read from the
installed package's executables once the image is built (`resolve_command`).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, replace

from .schema import ServerSpec


@dataclass(frozen=True)
class CatalogEntry:
    name: str
    runtime: str            # "python" | "node"
    package: str            # PyPI or npm package name
    command: tuple[str, ...]          # () until resolve_command() for a package entry
    known_versions: tuple[str, ...] = field(default_factory=tuple)  # informational; any pin is accepted
    default_workload: str | None = None
    bin: str | None = None            # package entries: which executable, if the package has several
    args: tuple[str, ...] = ()        # package entries: extra server arguments


def _py(name: str, *args: str) -> tuple[str, ...]:
    return (f"/opt/srv/bin/{name}", *args)


CATALOG: dict[str, CatalogEntry] = {
    # --- Python (PyPI) ---
    "mcp-server-time": CatalogEntry(
        "mcp-server-time", "python", "mcp-server-time", _py("mcp-server-time"),
        ("2026.11.18", "2026.11.27", "2026.12.5"), "workloads/mcp-server-time.yaml"),
    "mcp-server-fetch": CatalogEntry(
        "mcp-server-fetch", "python", "mcp-server-fetch", _py("mcp-server-fetch", "--allow-private-ips"),
        ("2026.11.27", "2026.12.5", "2026.12.11"), "workloads/mcp-server-fetch.yaml"),
    "mcp-server-git": CatalogEntry(
        "mcp-server-git", "python", "mcp-server-git", _py("mcp-server-git", "--repository", "/repo"),
        ("2026.11.27", "2026.12.5", "2026.12.11"), "workloads/mcp-server-git.yaml"),
    "mcp-server-sqlite": CatalogEntry(
        "mcp-server-sqlite", "python", "mcp-server-sqlite", _py("mcp-server-sqlite", "--db-path", "/workspace/test.db"),
        ("2025.1.14", "2025.4.25"), "workloads/mcp-server-sqlite.yaml"),
    "mcp-server-duckdb": CatalogEntry(
        "mcp-server-duckdb", "python", "mcp-server-duckdb",
        _py("mcp-server-duckdb", "--db-path", "/workspace/scratch/test.duckdb"),
        ("1.0.0", "1.0.1", "1.1.0"), "workloads/mcp-server-duckdb.yaml"),
    "mcp-server-calculator": CatalogEntry(
        "mcp-server-calculator", "python", "mcp-server-calculator", _py("mcp-server-calculator"),
        ("0.2.0", "0.2.1", "0.3.0"), "workloads/mcp-server-calculator.yaml"),
    # --- Node (npm) ---
    "server-filesystem": CatalogEntry(
        "server-filesystem", "node", "@modelcontextprotocol/server-filesystem",
        ("/opt/srv/bin/mcp-server-filesystem", "/workspace"),
        ("2.4.1", "2.4.2", "2.4.3"), "workloads/server-filesystem.yaml"),
    "server-memory": CatalogEntry(
        "server-memory", "node", "@modelcontextprotocol/server-memory",
        ("env", "MEMORY_FILE_PATH=/workspace/scratch/memory.jsonl", "/opt/srv/bin/mcp-server-memory"),
        ("2.2.1", "2.2.2", "2.2.3"), "workloads/server-memory.yaml"),
    "server-sequential-thinking": CatalogEntry(
        "server-sequential-thinking", "node", "@modelcontextprotocol/server-sequential-thinking",
        ("/opt/srv/bin/mcp-server-sequential-thinking",),
        ("2.1.1", "2.2.0", "2.2.1"), "workloads/server-sequential-thinking.yaml"),
    "server-everything": CatalogEntry(
        "server-everything", "node", "@modelcontextprotocol/server-everything",
        ("/opt/srv/bin/mcp-server-everything", "stdio"),
        ("2.3.1", "2.4.0", "2.4.1"), "workloads/server-everything.yaml"),
}


def upgrade_pairs(name: str | None = None) -> list[tuple[str, str, str]]:
    """Adjacent (older, newer) version pairs per server: (name, vN, vN+1)."""
    out = []
    for n, e in CATALOG.items():
        if name and n != name:
            continue
        out += [(n, a, b) for a, b in zip(e.known_versions, e.known_versions[1:])]
    return out


def workload_for(name: str, version: str) -> str:
    """Workload path for a server x version: `workloads/<name>@<version>.yaml` if it exists, else the default."""
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    specific = root / "workloads" / f"{name}@{version}.yaml"
    if specific.exists():
        return str(specific)
    return str(root / get_entry(name).default_workload)


def image_tag(name: str, version: str) -> str:
    return f"tripline/srv-{name}:{re.sub(r'[^A-Za-z0-9_.-]', '_', version)}"


# Registry names and pinned versions only: no URLs, paths, ranges, tags or option-like strings
# reach `npm install` / `pip install`.
_PACKAGE_NAMES = {
    "node": re.compile(r"(@[a-z0-9~][a-z0-9._~-]*/)?[a-z0-9~][a-z0-9._~-]*", re.I),
    "python": re.compile(r"[a-z0-9]([a-z0-9._-]*[a-z0-9])?", re.I),
}
_PINNED_VERSION = re.compile(r"[0-9][A-Za-z0-9_.+!-]{0,126}")


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def package_entry(runtime: str, package: str, version: str, *, bin: str | None = None,
                  args: tuple[str, ...] = ()) -> CatalogEntry:
    """Spec for any npm (runtime "node") or PyPI (runtime "python") package."""
    registry = "npm" if runtime == "node" else "pypi"
    if not _PACKAGE_NAMES[runtime].fullmatch(package):
        raise ValueError(f"not an {registry} package name: {package!r}")
    if not _PINNED_VERSION.fullmatch(version):
        raise ValueError(f"--version must be one pinned version such as 1.2.3, not {version!r}")
    if runtime == "python":
        package = re.sub(r"[-_.]+", "-", package).lower()  # PEP 503
    # The name is also the image name: the hash keeps e.g. @a/b and a-b apart. The prefix marks the
    # build recipe (no install scripts, wheels only), so images built with an older recipe are not reused.
    digest = hashlib.sha256(b"untrusted-v2:" + package.encode()).hexdigest()[:8]
    return CatalogEntry(f"{registry}-{_slug(package)}-{digest}", runtime, package, (), bin=bin,
                        args=tuple(args))


def resolve_command(entry: CatalogEntry, bins: list[str]) -> CatalogEntry:
    """Fill in a package entry's command from the executables its installed package provides."""
    have = ", ".join(sorted(bins))
    if not bins:
        raise ValueError(f"package {entry.package} has no executable (no bin entry / console script)")
    if entry.bin:
        if entry.bin not in bins:
            raise ValueError(f"package {entry.package} has no executable {entry.bin!r}; it has: {have}")
        chosen = entry.bin
    elif len(bins) == 1:
        chosen = bins[0]
    else:
        want = _slug(entry.package.rsplit("/", 1)[-1])
        matches = [b for b in bins if _slug(b) == want]
        if len(matches) != 1:
            raise ValueError(f"package {entry.package} has several executables, pick one with "
                             f"--bin NAME: {have}")
        chosen = matches[0]
    return replace(entry, command=(f"/opt/srv/bin/{chosen}", *entry.args))


def get_entry(name: str) -> CatalogEntry:
    try:
        return CATALOG[name]
    except KeyError:
        raise SystemExit(f"unknown server {name!r}; known: {', '.join(sorted(CATALOG))}")


def server_spec(name: str, version: str, entry: CatalogEntry | None = None) -> ServerSpec:
    e = entry or get_entry(name)
    return ServerSpec(name=name, version=version, image=image_tag(name, version),
                      command=list(e.command), runtime=e.runtime)
