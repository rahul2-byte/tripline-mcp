"""Runtime-base launcher rules: what a Landlock policy needs that strace cannot show.

Everything here is derived from the image being run (one throwaway `docker run ... sh` probe),
except the loader candidates, which are a fixed list of the two standard dynamic-loader paths.
Not learned from traces, so it is documented as "base" in docs/ENFORCE.md.

1. ELF loader: strace never shows ld.so being opened, but Landlock needs exec+read on it
   (glibc /lib64/ld-linux-x86-64.so.2 ..., musl /lib/ld-musl-x86_64.so.1). Any candidate that exists.
2. Shebang interpreters: strace shows execve of the script, not of the interpreter. For every
   exec path in the policy that starts with `#!`, the interpreter (and for `#!/usr/bin/env X`,
   env and X via PATH) is resolved with readlink -f inside the image and gets an exec rule.
3. Writes to files that do not exist in the image yet cannot be Landlock path rules (the rule
   needs an existing path). Such an exact write is replaced by write on its parent directory (plus read on it
   when the policy also reads that file, because O_RDWR|O_CREAT needs both on the new inode),
   unless the parent is `/` or a sensitive path (then it is dropped). check() still flags any
   write that is not exactly in the policy, so the coarser Landlock rule only widens blocking
   power, not what is reported.
3a. If that parent directory is not in the image either, the server created it (mkdir is not traced):
   `mkdir <parent>` makes the launcher create it, as the server uid, before the restriction, so the
   rules on it can attach. read is also granted when a file in it was read (written, then renamed).
3b. Read globs (random temp names, policy.py "Runtime noise") become `read <static parent>` since Landlock has no globs.
4. Base env (not learned): vars needed before the in-process shim can observe anything.
5. Base paths for the recorder itself: read the shims, write the env channel directory.
6. Base network: TCP connect to the sidecar proxy port (hosts are enforced by the sidecar).
"""
from __future__ import annotations

import posixpath
import subprocess

from .recorder.docker import SERVER_HOME

from .policy import SIDECAR_PROXY_PORT, Policy, _glob_static_parent, is_sensitive

LOADER_CANDIDATES = (
    "/lib64/ld-linux-x86-64.so.2",
    "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "/lib/ld-musl-x86_64.so.1",
)
BASE_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "TZ", "PYTHONPATH", "PYTHONDONTWRITEBYTECODE",
            "PYTHONUNBUFFERED", "NODE_OPTIONS")
SIDECAR_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy")

_PROBE = r'''
for a in "$@"; do
  k=${a%%:*}; p=${a#*:}
  case "$k" in
    L) [ -e "$p" ] && echo "L $(readlink -f "$p")" ;;
    W) if [ -e "$p" ]; then echo "W1 $p"; else echo "W0 $p"; fi ;;
    E)
      if [ "$(head -c2 "$p" 2>/dev/null)" = "#!" ]; then
        line=$(head -n1 "$p" | cut -c3-)
        interp=$(echo "$line" | cut -d' ' -f1)
        arg=$(echo "$line" | cut -s -d' ' -f2)
        echo "T $(readlink -f "$interp")"
        case "$(basename "$interp")" in
          env) [ -n "$arg" ] && { c=$(command -v "$arg") && echo "T $(readlink -f "$c")"; } ;;
        esac
      fi ;;
  esac
done
'''


def probe_image(image: str, loaders: tuple[str, ...], exec_paths: list[str],
                write_paths: list[str]) -> dict[str, list[str]]:
    args = [f"L:{p}" for p in loaders] + [f"E:{p}" for p in exec_paths] + [f"W:{p}" for p in write_paths]
    cmd = ["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", "--read-only", "--entrypoint", "sh",
           image, "-c", _PROBE, "tl-probe", *args]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if p.returncode != 0 and not p.stdout:
        raise RuntimeError(f"image probe failed: {p.stderr.strip()}")
    out: dict[str, list[str]] = {"L": [], "T": [], "W1": [], "W0": []}
    for line in p.stdout.splitlines():
        k, _, v = line.partition(" ")
        if k in out and v:
            out[k].append(v)
    return out


def launcher_rules(policy: Policy, image: str, *, mode: str = "enforce", sidecar: bool = True) -> str:
    """Complete rules file text: policy rules (with nonexistent writes widened) + runtime base."""
    exact_writes = [r["path"] for r in policy.fs_write if r["match"] == "exact"]
    parents = sorted({posixpath.dirname(p) for p in exact_writes} - {"", "/"})
    probe = probe_image(image, LOADER_CANDIDATES, [e["path"] for e in policy.exec], exact_writes + parents)
    missing = set(probe["W0"])

    rules = policy.to_launcher_rules(mode).splitlines()
    readable = {line.partition(" ")[2] for line in rules if line.startswith("readfile ")}
    lines = []
    for line in rules:
        kind, _, path = line.partition(" ")
        if kind == "readfile" and path in missing:
            continue  # replaced below by a parent grant (the path does not exist, so the rule would be skipped)
        if kind == "write" and path in missing:
            parent = posixpath.dirname(path)
            if parent in ("", "/") or is_sensitive(parent):
                lines.append(f"# dropped write {path}: does not exist and parent {parent!r} is too broad")
            else:
                lines.append(f"# {path} does not exist in the image: granting its parent directory")
                # the server created the directory too. HOME is absent from the image but made by the entry
                # script and holds the canaries, so it never counts.
                new_dir = parent in missing and parent not in (SERVER_HOME, posixpath.dirname(SERVER_HOME))
                if new_dir:
                    lines.append(f"mkdir {parent}")
                lines.append(f"write {parent}")
                # opened O_RDWR|O_CREAT: Landlock also needs read on the new file. In a directory the server
                # itself created, a file it also read may have arrived by rename, which strace does not show.
                if path in readable or (new_dir and any(posixpath.dirname(r) == parent for r in readable)):
                    lines.append(f"read {parent}")
            continue
        lines.append(line)

    # Random temp files (tempfile: O_RDWR|O_CREAT) need read as well as write on the new inode, and Landlock
    # has no globs: grant read on the glob's static parent (e.g. /tmp). Known cost: files under that
    # directory that the policy does not list become readable (canaries live under HOME=/home/tlsrv, not /tmp); check()
    # still reports such reads as findings, it just cannot block them. Only servers whose policy
    # contains a random-name glob are affected.
    for r in policy.fs_read:
        if r["match"] == "glob":
            parent = _glob_static_parent(r["path"])
            lines.append(f"# read glob {r['path']}: granting read on its parent directory (see runtime_base.py)")
            lines.append(f"read {parent}")

    base = ["# --- runtime base (derived from the image; see docs/ENFORCE.md) ---"]
    base += [f"exec {p}" for p in sorted(set(probe["L"]))]
    base += [f"exec {p}" for p in sorted(set(probe["T"]))]
    base += ["read /tripline-shims", "write /trace", "readfile /proc/sys/vm/overcommit_memory"]
    if sidecar:
        base.append(f"connect {SIDECAR_PROXY_PORT}")
    base += [f"env {n}" for n in BASE_ENV + (SIDECAR_ENV if sidecar else ())]
    return "\n".join(lines + base) + "\n"
