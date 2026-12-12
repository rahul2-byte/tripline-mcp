# Tripline user guide

This guide covers installing Tripline, what each command does, how to write a rules file, where data is kept,
how to remove the hooks, and what goes wrong. The design notes are in `docs/`; this guide links to them and does
not repeat them.

Every command in this guide was run from a checkout of this repository, with a temporary `TRIPLINE_HOME` and a
temporary project folder. Where a command was not run (for example the full benchmark), the guide says so.

## What Tripline is

An MCP server is a program your coding agent starts on your machine. It can read your files, read your
environment variables, and open network connections. Servers update on their own. A server you trusted last
month can ship a version that reads `~/.ssh` and sends it somewhere.

Tripline is a safety layer that sits outside the agent. It does not try to judge the agent's prompts. It limits
what a server process can do, and it records what agents ask for. It has two parts:

- **Offline (kernel-enforced).** Run a server once in a container under a workload, and Tripline writes a policy
  listing the files, programs, hosts and environment variables it used. Later versions run under that policy on
  Linux, and anything outside it is blocked and reported. This is for MCP servers you run in a container.
- **Live (for coding agents).** Tripline sits in front of an agent's tool calls and MCP servers. It applies
  rules to each call, blocks the ones that break them, records everything in a local database, and shows that
  database in a dashboard. This needs no Docker and no kernel support.

Neither part is a sandbox for a determined program. The limits section at the end lists what each one can and
cannot stop.

## Install

Requirements:

- Python 3.12 or 3.13 and `uv`.
- For the offline pipeline only: Linux with Docker, and a kernel with Landlock (ABI 4 or later, for TCP rules).
- The live features run on Linux and need neither Docker nor Landlock.

From a checkout:

```bash
git clone https://github.com/rahul2-byte/tripline-mcp tripline && cd tripline
uv sync
uv run tripline --version
```

`uv sync` installs the two runtime dependencies (`mcp`, `pyyaml`) and the test dependency (`pytest`) into
`.venv/`. Nothing heavy is installed. The command `uv run tripline` runs the copy in this checkout. You can also
call `.venv/bin/tripline` directly, which the hooks below do.

Use a checkout you will keep. The Claude Code hook records the absolute path of this checkout's Python, so
moving or deleting the checkout breaks the hook. Reinstall the hook after a move (see below).

Run the test suite with:

```bash
uv run pytest
```

## Offline pipeline: observe, policy, run, diff, bench

Run these from the repository root. The catalog's workload files are given as relative paths, so commands run
from another folder fail (see Troubleshooting).

### observe

Runs one version of a server in Docker, under a scripted workload, and writes `trace.json`:

```bash
uv run tripline observe --server mcp-server-time --version 2026.12.5 --out runs/v1
```

The server runs in a container with all capabilities dropped and no route to the internet. Canary secrets, never
real ones, are placed where a leak would show. If the server image for that version does not exist, `observe`
builds it with `docker build` first. When it finishes it prints a summary line:

```
trace: runs/v1/trace.json  (814 events, 1.73s)
summary: files_read=698, files_written=0, execs=1, hosts=0, dns=0, connects=0, env=17, canary_hits=0
workload mcp-server-time: 4/4 calls ok
```

`--variant ID` runs a seeded malicious variant from `variants/` instead of `--server` and `--version`.
`--no-sidecar` removes the network sidecar. `--json` prints one JSON document on stdout. See `docs/RECORDER.md`
for what is recorded.

### policy

Turns one or more traces of the same server and version into one policy file:

```bash
uv run tripline policy runs/v1/trace.json -o runs/policy.yaml
```

Pass several traces to merge them. The policy lists the paths the server may read and write, the programs it may
run, the hosts and TCP ports it may reach, and the environment variables it may see. The file also records how
many rules are exact, which are prefixes, and how each was derived. Read it before you trust it. See
`docs/POLICY.md`.

### run

Runs a version under a policy, and enforces it:

```bash
uv run tripline run --variant evil-a1a2a3a4 --policy runs/policy.yaml --out runs/evil --fail-on medium
```

Use `--server` and `--version` instead of `--variant` to run a catalog version. `--mode nodefense` records
without applying the policy, which is useful for comparison. The command writes `trace.json` and `findings.json`
under `--out`, and prints a summary such as `mode enforce: 10 findings, 5 blocked`. See `docs/ENFORCE.md`.

Enforcement needs Linux Landlock. The launcher `build/tl-launch` is built on first use by an Alpine container,
which needs network access once. See `docs/LAUNCHER.md`.

### diff

Lists behaviour in a trace that the policy did not allow, ranked by severity:

```bash
uv run tripline diff --policy runs/policy.yaml runs/evil/trace.json
```

Or read the findings that `run` already wrote:

```bash
uv run tripline diff --findings runs/evil/findings.json
```

The output is a table with severity, rule, the item (file, host, command, variable), whether it was blocked, and
the evidence. Read the table as a list of what the new version tried to do, not as a verdict.

### bench

The benchmark runs the corpus of real servers and seeded variants under each condition and writes
`results/**/*.json`. Its metrics are in `results/results.md`, which is generated from those files and is not
edited by hand:

```bash
uv run tripline bench --report        # print the table from existing results
```

`--report --md PATH` writes the same report to a file, replacing it if it exists. `results/results.md` is the file
the project keeps; do not overwrite it unless you mean to regenerate it.

`--report` only reads existing results. A full `tripline bench` run builds many images and takes a long time; it
was not run for this guide. `--quick` runs a smaller version. `--force` reruns cases whose result files exist.
See `docs/BENCH.md`, `docs/CORPUS.md` and `docs/RESULTS.md`.

### Exit codes

These apply to every command that gives a verdict:

| code | meaning |
|---|---|
| 0 | clean |
| 1 | findings at or above `--fail-on` (default `medium`); `run` and `diff` accept `critical`, `high`, `medium`, `low` or `never` |
| 2 | usage or environment error (missing file, bad policy, Docker not reachable) |
| 130 | interrupted with Ctrl-C |

With `--json`, `run` and `observe` print a single JSON document on stdout and human-readable output on stderr.
Set `TRIPLINE_DEBUG=1` to see the traceback for an error that is normally printed as one line.

## Live: `tripline wrap` (MCP gateway)

`tripline wrap` sits between an agent and one MCP server. The agent starts `tripline wrap` as if it were the
server. Tripline starts the real server, relays the messages both ways, records them, and refuses calls that
break a rule. A refused call gets an error result, and the server never sees it.

Print the configuration for your agent:

```bash
uv run tripline wrap --print-config -- npx -y @modelcontextprotocol/server-filesystem /path/to/project
```

The output is an `mcpServers` block for clients that read that format (for example Cursor's
`.cursor/mcp.json` or Claude Desktop) and a `claude mcp add` line for Claude Code. Paste one of them into your
agent's configuration. The command you pass after `--` is the real server.

Set `--workspace` in the agent configuration to the project folder. Without it, the workspace is the folder the
agent starts the gateway in, which may not be the project. Relative paths in a tool call's arguments are resolved
against `--workspace` when it is set. The options (`--name`, `--rules`, `--monitor`, `--repin` and others) are in
`docs/GATEWAY.md`.

What it does, in short:

- It records the session, the tool list, every tool call with its arguments, and the results.
- It blocks a call that breaks a rule. The agent receives `isError: true` and the rule name, for example
  `Tripline blocked this call. Rule: tool-denied. Reason: tool 'leak' is on the deny list. It was not sent to the server.`
- It pins each tool's description and input schema from the server's first tool list (all of its pages). A tool that
  appears or changes in any later listing of the same session, or in a later session, is blocked until you review the
  change and run the gateway once with `--repin`.
- It masks secrets by pattern before storing anything: common key formats, `NAME=value` assignments and
  secret-named fields (`password`, `token`, `api_key`, `key`, ...), including short values and `--flag value`
  command-line secrets.

With Claude Code and the MCP filesystem server in a container with no network, reads and writes were allowed and a
read of `.env` was blocked. Tested with a small stdio test server: a denied tool, a read of a path under `.ssh`, and a changed
description were each blocked and recorded; an allowed call went through. A secret in a call's arguments was
recorded as `[redacted:github-token]` and passed through (it warns, it does not block, by default).

Only stdio servers are supported. The gateway sees only MCP traffic through the entry you configured. An agent's
own shell and file tools are not in its view; use the hooks for those.

## Live: `tripline hook` (Claude Code and other agents)

### Claude Code

Install the hooks into a project:

```bash
uv run tripline hook install --project /path/to/project --dry-run   # show the change, change nothing
uv run tripline hook install --project /path/to/project
```

Install keeps your other settings and hooks, is safe to run twice, and writes a backup named
`settings.json.tripline-bak-<time>-<pid>` before it changes an existing file. It prints the diff it applied.
A file it cannot parse is left alone. Restart Claude Code afterwards.

The hooks write into `<project>/.claude/settings.json`. Installing into your home folder with `--user` writes
`~/.claude/settings.json`; that form was not run for this guide.

Each tool call is checked before it runs (`PreToolUse`), and a blocked call exits with a message such as:

```
tripline blocked Bash: command matches '...' [dangerous-command]
```

Tested in a temporary project: `curl ... | sh` was blocked; `ls` was allowed; a write to
`.tripline/rules.yaml` was blocked by the self-protection rule; a read of `/tmp/x/.ssh/id_rsa` was blocked.
The events are stored in the database.

The hook checks the rules before a call. It also records tool results, session start and end, and the final
reply. The events and what each one means are in `docs/HOOKS.md`.

In a live Claude Code session (Claude Haiku), the hook blocked a read of `.env` and recorded the model name. Check
that the blocks you expect happen in your own first session.

### Other agents

Any agent that can run a command before a tool call can use the generic form. It reads one JSON object on stdin
and exits 0 to allow or 2 to block:

```bash
echo '{"agent":"my-agent","model":"m","session":"s1","tool":"shell","args":{"command":"ls"},"cwd":"/work"}' \
  | uv run tripline hook generic
```

Blocked calls print the reason on stderr and exit 2. Input that is not valid JSON blocks in enforce mode. The
generic form records calls only: it has no result checks and no claim checks.

### Claim checks

When Claude Code sends the final reply (the `Stop` event), Tripline checks two kinds of statement against the
recorded session:

- "tests / build / lint pass", when no such command succeeded in this session, or the last one failed;
- "I created `FILE`" or "I edited `FILE`", when no successful write is recorded and the file does not exist.

A match is stored as a `claim` event with rule `unsupported-claim` and severity `medium`. Nothing is blocked.
Claude Code shows a one-line note such as:

```json
{"systemMessage": "Tripline: 1 unsupported claim(s) in the last reply; see `tripline ui`."}
```

Tested: a reply that said "I created `src/new_module.py`" was flagged; a reply that said "All tests pass" was not
flagged after `uv run pytest -q` had succeeded in the session.

The check is deliberately narrow. It skips questions, plans, conditions, negations, quotes and code. It stays quiet
when a command's exit status is hidden (`| tail`, `|| true`, background runs) or when a script or `make` might have
run the check. If it did not see a session from the start, or left out older events of a very long one, it does not
say a command never ran; a failed last run is still reported. It only reads English. A missed
claim is expected, and a passing check is not evidence that the reply is true.

The claim check has unit tests. It has not fired in a live Claude Code session.

### Removing the hooks

```bash
uv run tripline hook install --project /path/to/project --uninstall
```

This removes only Tripline's hook entries. Your other hooks stay. A backup is written first, as with install.
If the file held nothing else, it is left as `{}`. Delete it yourself if you want it gone. Restart Claude Code.

To remove the user-level hooks, add `--user` instead of `--project`. Both remove the hooks only; they do not
delete the database or the backups.

Self-protection is meant to stop an agent from editing the hook settings and Tripline's own files. It blocks writes
to `.tripline/`, `.claude/settings*.json`, everything under `$TRIPLINE_HOME` (`live.db`, `pins.json`, `pins.lock`)
and your user rules file, and running `tripline hook install` — through any tool argument name (nested arguments
included) and through shell commands (redirects, `tee`, `cp`, `mv`, `rm`, ...). The same self-protection runs in
`tripline wrap`. A write to `.tripline/rules.yaml` was blocked in testing. Uninstall from your own terminal, not
from an agent session.

For the MCP gateway there is no installer. Remove the `wrap` entry from your agent's MCP configuration.

## Live: `tripline ui` (dashboard)

```bash
uv run tripline ui                  # prints http://127.0.0.1:7321/?token=<random per run>
uv run tripline ui --demo --open    # scripted example in a temporary database
uv run tripline ui --db PATH --runs runs
```

The dashboard reads the event database and any recorded runs (`findings.json` and `trace.json` folders). It
listens on 127.0.0.1 only, and it rejects any `Host` header other than the local address. Every request — the
page, its files, the API and the event stream — must carry the random per-run token that `tripline ui` prints in
the startup URL (open that URL in a browser; use `?token=...` or an `Authorization: Bearer` header for the
API). The token is compared in constant time, is never written to the database or the logs, and changes on every
start, so another local user or process that can reach the port cannot read the events without seeing that URL.

`--demo` writes a scripted scenario into a temporary database and marks everything as demo data. It never touches
your database. It was run and its API answered.

Tested on a temporary database: the stats, event and run endpoints returned data with the token and got 403
without it or with a wrong one; a request with a foreign `Host` header got 403; a POST got 405; the page was
served with a Content-Security-Policy and carries the token for its own requests. The pages themselves were not
checked in a browser. The full list of pages and endpoints is in `docs/DASHBOARD.md`.

## Rules file

The gateway and the hooks read the same rules format, from the same chain of files:

1. the built-in defaults;
2. your user file, `$XDG_CONFIG_HOME/tripline/rules.yaml` (or `~/.config/tripline/rules.yaml` when
   `XDG_CONFIG_HOME` is not set) — you may widen or tighten anything here;
3. an explicit `--rules FILE` (`tripline wrap --rules`, `tripline hook --rules`), which has the same full
   authority as your user file;
4. the project's `<project>/.tripline/rules.yaml`, which may only **tighten**: it cannot set `mode: monitor`,
   lower `secrets` or `outside_workspace`, add `allow_paths`, or widen `allow_tools` or `workspace`. Its
   `deny_tools`, `deny_paths` and `deny_commands` are added to yours (project `deny_commands` run last, only
   for calls no other rule blocks). Widening settings in it are ignored and reported, so a cloned repository
   cannot switch the guard off. The project file currently applies to `tripline hook` only — `tripline wrap`
   reads the defaults, the user file and an explicit `--rules`.

`tripline rules check` validates the files and prints which files apply, which project settings were ignored, the
effective rules, and notes (the project file applies to `hook` only, not `wrap`; project `deny_commands` run last).
`--json` prints one JSON document instead:

```bash
uv run tripline rules check                            # the current directory as the project
uv run tripline rules check --project /path/to/project --rules FILE
```

The keys are:

| key | type | meaning |
|---|---|---|
| `mode` | `enforce` or `monitor` | `monitor` records and warns, and never blocks |
| `allow_tools` | list of globs | if not empty, a tool must match one of these |
| `deny_tools` | list of globs | a matching tool is blocked |
| `workspace` | list of paths | writes outside these are flagged |
| `allow_paths` | list of paths | exceptions to the sensitive-path rule |
| `deny_paths` | list of globs | a path matching one of these is blocked |
| `deny_commands` | list of regular expressions | a shell command matching one of these is blocked, in addition to the built-in list |
| `secrets` | `block`, `warn` or `off` | a secret in a call's arguments |
| `outside_workspace` | `block`, `warn` or `off` | a write outside `workspace` |

Any other key is an error, and the call is refused (see Troubleshooting). Lists must be lists of strings.

Tool names are matched as globs against the name the agent uses (`delete_*`, `shell`). Path rules compare the
resolved absolute path, following symlinks where the path exists. Paths that look like keys or
credentials are blocked by default (see `is_sensitive` in `src/tripline/policy.py`), unless an `allow_paths` entry
covers them.

The built-in command list is `DEFAULT_DENY_COMMANDS` in `src/tripline/live/rules.py`. It blocks a download piped
or chained (`|`, `&&`, `;`, a newline, or via `tee`) into a shell or another interpreter, `rm -rf` of the home
directory or root, `mkfs` and `dd` to a device, forced `git push`, `chmod 777`, and reverse shells. Your
`deny_commands` are added to this list; a rules file cannot remove a built-in entry.

A sample file:

```yaml
mode: enforce
deny_tools:
  - "delete_*"
allow_tools:
  - "shell"
  - "Read"
  - "Write"
deny_paths:
  - "/srv/prod/*"
workspace:
  - "."
outside_workspace: block
secrets: warn
deny_commands:
  - '\bterraform\s+destroy\b'
```

Run through `tripline hook generic --rules`, this file blocked `terraform destroy` (`dangerous-command`),
`delete_file` (`tool-denied`), `web_fetch` (`tool-not-allowed`), a write to `/etc/motd` (`outside-workspace`),
and a read of `/srv/prod/config.json` (`path-denied`). A write to `src/a.py` in the workspace was allowed, and a
secret in a command was recorded as a warning. With `mode: monitor` the same `terraform destroy` was recorded as a
warning and allowed.

An unknown key such as `block_all: true` makes the hook fail, and in enforce mode the call is blocked.

## Where data is stored

| what | where |
|---|---|
| live events (gateway, hooks, claims) | `$TRIPLINE_HOME/live.db` |
| pinned tool descriptions and schemas | `$TRIPLINE_HOME/pins.json` (plus `pins.lock`) |
| your live rules file | `$XDG_CONFIG_HOME/tripline/rules.yaml` (or `~/.config/tripline/rules.yaml`) |
| offline runs (`observe`, `run`) | the `--out` folder, by default `runs/...` under the current folder |
| benchmark results | `results/` in the checkout |

`TRIPLINE_HOME` defaults to `~/.local/state/tripline` when it is not set. The `--db` option of `wrap` and `ui`
overrides the database path. The demo database is in a temporary folder under `/tmp`.

The database holds tool arguments, results and file paths. Secrets are masked by pattern before they are stored:
known key formats, `NAME=value` assignments (including quoted values with spaces), secret-named JSON fields (a field
named `key` is masked when its value is at least 8 characters, so a sort key like `{"key": "name"}` stays readable;
identifier-shaped names like `session_id` or `token_count` stay readable too, while `session_token` is masked), URL
userinfo passwords (`https://user:pass@host`), `--flag value` / `--flag=value` command-line secrets, and `-p`
passwords of database clients, `sshpass` and `docker login`, including short passwords. A pattern can still miss a secret, and masking can occasionally catch an
ordinary value. Treat the database as sensitive. Deleting `pins.json` forgets every pinned tool, so
the next list is trusted again. Deleting `live.db` clears the history; both files are created again when needed.

## Troubleshooting

**`tripline: error: [Errno 2] No such file or directory: 'workloads/...yaml'`** (`observe` or `run`)
The default workload path is relative. Run the command from the repository root, or pass `--workload` with an
absolute path.

**`tripline: error: docker build failed ...` or Docker errors from `observe`**
Check that Docker is running and that your user can reach it (`docker version`). The message includes the build
command that failed.

**`tripline: error: cannot read PATH: ...`**
The file does not exist or cannot be read. Check the path. `TRIPLINE_DEBUG=1` shows the traceback.

**A tool call is blocked with "the hook failed"** (Claude Code or `hook generic`)
The rules file is unreadable, has an unknown key, or has a bad regular expression. The message names the file
and the error. Run `tripline rules check --project DIR` to validate the files and see which ones apply. Fix the
YAML. The hook blocks in enforce mode until the file is fixed. `monitor` mode with a broken file still counts as
enforce.

**A pinned tool is blocked after the server updated**
The gateway saw a changed description or schema. Read the new description, then run the same `wrap` command once
with `--repin` added, start the agent, and remove `--repin` again. Accepting a change is a decision, so do not
do it without reading.

**Claude Code does not seem to call the hook**
Check the file with `tripline hook install --project DIR --dry-run`; it should say `already up to date`. Restart
Claude Code. The hook command uses the absolute path of the Python in the checkout where you installed it. If that
checkout moved or its `.venv` was removed, reinstall from the new checkout.

**The dashboard is empty**
It reads one database. Check that `--db` (or `TRIPLINE_HOME`) on `ui` is the same one the gateway or hook writes to.

**Nothing is blocked in `monitor` mode**
That is intended. Monitor records and warns only.

**Containers left behind after an interrupted run**
Run `uv run tripline cleanup`. It removes only containers and networks labelled `tripline=1` that no live run owns.
It never prunes, so it leaves other containers alone.

## Limits

Read these before you rely on Tripline for a decision.

- **Rules match text.** The rules look at what a call asks for: a command string, a path, a tool name. A
  determined agent can get around a command pattern with variables, encodings, a generated script or an alias.
  Self-protection stops accidents and casual edits. It does not stop a determined agent running as your user.
- **Not a sandbox.** The live parts judge calls. They do not limit what a process does once it runs. Only the
  offline `run` applies kernel rules (Landlock) to a server. See `docs/ENFORCE.md`.
- **Cursor and Codex are untried.** No session with either has been run.
- **The claim check has tests but has not fired in a live session.** Its patterns are few and plain by design.
- **The Claude Code hook has had little live use.** One live check blocked a `.env` read. The model name shown in
  events is read from the transcript, whose layout may change between Claude Code versions.
- **Tool descriptions can still steer the model.** A changed description is recorded and its calls blocked, but the
  changed text still reaches the model. The model may use other tools to do what the description asks.
- **Trust on first use.** A server that was already malicious when first pinned is pinned as it is.
- **Pins cover descriptions and input schemas only.** Titles, annotations, output schemas, prompts, resources and
  server instructions are not pinned.
- **Secret detection is by pattern.** It misses some secrets.
- **Offline results are for the corpus.** The seeded variants were written by the project and may be easier to catch
  than real attacks. Time bombs (A8) are missed, because a single observation run does not see them. Description-only
  poisoning (A7) is not visible to syscall tracing. The benchmark is small and its intervals are wide. See the
  README's limits section.
- **Linux only** for the offline enforcement. The live parts were run on Linux only.
- **English only** for claim checks.
- **Each hook call starts a Python process**, which adds a small delay to every matched tool call. The number and its
  method are in `docs/HOOKS.md`.
