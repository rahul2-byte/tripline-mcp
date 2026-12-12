# tl-launch (Landlock launcher, TRIP-6)

`tl-launch --rules FILE -- CMD [ARGS...]` confines itself with Linux Landlock, filters the environment, then `execve`s CMD.
Static binary (`launcher/tl-launch.c`, built by `launcher/build.sh` in `alpine:3` with `gcc -static`), so it runs in
python:slim, node:slim and alpine. `tripline.launcher.ensure_launcher()` builds it to `build/tl-launch` (hash of source in
`build/tl-launch.sha256`) and returns the host path; mount it read-only at `/tripline-bin/tl-launch`.
Landlock UAPI structs/constants are defined locally (not from `<linux/landlock.h>`), so build-image headers do not matter.

## Rules file (shared with the policy synthesizer; one rule per line, single space separator)
Lines starting with `#` and blank lines are ignored. No trailing comments (the rest of the line is the argument).
```
mode enforce|audit   # default enforce if absent; at most once. audit = env filter only, no Landlock
read <path>          # read_file + read_dir beneath path (a file path: read_file only)
readfile <path>      # read_file
listdir <path>       # read_dir on that directory only
write <path>         # dir: write_file, truncate, ioctl_dev, make_*, remove_*, refer beneath it. file: write_file, truncate, ioctl_dev
exec <path>          # execute + read_file (file, or files beneath dir)
mkdir <path>         # enforce only: create the directory and its parents before the restriction (grants nothing)
connect <port>       # allow TCP connect to this port
env <NAME>           # keep this env var; all others are removed
```
Paths must be absolute. Unknown directive / malformed line / bad port / missing rules file -> `tl-launch: error: ...`, exit 126,
nothing executed. A rule whose path does not exist (or cannot be opened) is skipped with a stderr warning (less access, so safe).
Rule paths are opened with symlinks followed: **rules apply to the resolved real file**, so the synthesizer must emit
resolved paths or any path that resolves to the intended target (e.g. `/lib64/ld-linux-x86-64.so.2` works).
Start line on stderr: `tl-launch: mode=enforce abi=N rules=M env_kept=K` (rules = parsed rule lines, env_kept = allow-listed
vars actually present; no values).

## Behavior
- ABI via `landlock_create_ruleset(NULL,0,VERSION)`. Handled FS rights are masked per ABI: base 13 (v1), +refer (v2), +truncate (v3),
  +ioctl_dev (v5). ABI>=4: `connect` handled (ports not listed are denied, `bind` is NOT handled; UDP is not covered by Landlock).
  ABI<4: `connect` rules are ignored with a warning. ABI>=6: scoped abstract-unix-socket + signal. Enforce with ABI<1 -> exit 126.
  Verified ABI 11 on kernel 7.3.5 inside Docker default seccomp with `--cap-drop ALL --security-opt no-new-privileges --user 1000:1000`.
- Any failure creating/adding/restricting in enforce mode -> exit 126.
- New env = only `env` names present in the original environment. Command lookup for a CMD without `/` uses the ORIGINAL `PATH`
  (default `/usr/local/bin:/usr/bin:/bin` if unset), even though PATH is stripped from the child unless allow-listed.
  If CMD cannot be executed: 127 if not found, else 126 (this includes a Landlock denial of exec).
- Rules are read before restriction; the rules file itself need not be allowed.

## Findings for the policy synthesizer
- **Exec needs read.** On this kernel an `execve` of an ELF fails with EACCES unless both the binary and its ELF interpreter
  (`ld.so`, which strace does NOT show as an openat) have read_file and execute. So `exec` implies `readfile`, and the dynamic
  loader must always get an `exec` rule: glibc `/lib64/ld-linux-x86-64.so.2` (resolves to /usr/lib/x86_64-linux-gnu), musl
  `/lib/ld-musl-x86_64.so.1`. Shell scripts need exec on the interpreter too (and read on the script).
- **Directory listing** (`os.listdir`, `readdir`) needs `listdir`/`read` on that directory; `write` on a dir does not allow listing it.
  `openat` of a directory needs read_dir too. stat/access are not governed by Landlock and always work.
- **Executed files are not hidden:** reading a file that is only in `exec` is allowed (implied read_file).
- Creating files needs `write` on the parent directory; truncate-on-open needs write on the file or its dir.
- `write` rights on a file path are file-only (write_file, truncate, ioctl_dev); the launcher masks the rest.
- Missing paths are skipped, so policies learned on version N can name paths that vanish in N+1.

## Minimal rule set for `python3.12 script.py` in python:3.12-slim (found by trial)
```
exec /usr/local/bin/python3.12
exec /lib64/ld-linux-x86-64.so.2
readfile /usr/local/lib/libpython3.12.so.1.0
readfile /lib/x86_64-linux-gnu/libc.so.6
readfile /lib/x86_64-linux-gnu/libm.so.6
read /usr/local/lib/python3.12        # stdlib + site-packages (site-packages lives here in this image)
readfile /script.py                   # the script itself
```
Not needed: `/etc/ld.so.cache`, `/usr/lib`, `/lib` dirs, listing `/usr/local/lib`. Running `python3` (a symlink) works because
rules resolve to `python3.12`; the symlink itself needs no rule. Not verified with a Node image (alpine musl + busybox cat verified).

## Tests
`uv run pytest tests/test_landlock.py -rs` (marker `docker`; skipped without Docker or `python:3.12-slim`).
