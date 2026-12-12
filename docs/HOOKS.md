# Coding-agent hooks

`tripline hook` puts the live rules in front of a coding agent's tool calls, records what ran,
and checks a few plain claims in the agent's final reply against that record.

## Claude Code

    tripline hook install                      # <current dir>/.claude/settings.json
    tripline hook install --project DIR
    tripline hook install --user               # ~/.claude/settings.json
    tripline hook install --dry-run            # show the diff, change nothing
    tripline hook install --uninstall

Install keeps your other settings and hooks, is safe to repeat, writes a backup
(`settings.json.tripline-bak-*`) before changing an existing file, and prints the diff. A file it
cannot parse is left untouched. Restart Claude Code afterwards.

The command written is `<this python> -P -m tripline.cli hook claude-code`: an absolute path,
so reinstall if the environment moves, and do not commit it to a shared repository. Install from
a lasting environment, not a temporary `uvx` one.

| Event | What happens |
|---|---|
| `PreToolUse` | rules are applied; `block` exits 2 with one line on stderr; the call is recorded |
| `PostToolUse`, `PostToolUseFailure` | the result is recorded as succeeded or failed |
| `SessionStart`, `SessionEnd` | recorded |
| `Stop` | the final reply is checked for unsupported claims |

The model is read from the latest assistant message in the transcript, else `unknown`.

## Rules

The rules chain: the built-in defaults, then your user file (`$XDG_CONFIG_HOME/tripline/rules.yaml`,
else `~/.config/tripline/rules.yaml`), then `--rules FILE` when given (full authority, like the user
file), then `<project>/.tripline/rules.yaml`, which may only **tighten**: it cannot set `mode: monitor`,
lower `secrets` or `outside_workspace`, add `allow_paths`, or widen `allow_tools` or `workspace`; its
`deny_*` lists are added to yours (project `deny_commands` run last, only for calls nothing else
blocks), and widening settings in it are ignored and reported. The project file applies to the hook
only — `tripline wrap` reads the defaults, the user file and an explicit `--rules`. `tripline rules check` prints the applied files, the ignored project
settings and the effective rules.

The project (also the workspace) is `CLAUDE_PROJECT_DIR` when Claude Code sets it, else the call's `cwd`, so a
`cd` into a subdirectory does not drop your rules.

Always added, as rule `self-protection` (it also runs inside `tripline wrap`, through `Rules.evaluate`):
changes to `.tripline/`, `.claude/settings*.json`, everything under `$TRIPLINE_HOME` (`live.db`,
`pins.json`, `pins.lock`), your user rules file, and running `tripline hook install`. Path arguments are
checked under any argument name, nested ones included (for example `edits: [{target: ...}]`); file-content
arguments are not treated as paths. Shell redirects and write commands (`>`, `>>`, `tee`, `cp`, `mv`, `rm`, ...)
count as writes. In `mode: monitor` this, like every rule, only warns.

## Errors

In enforce mode, if the hook itself fails before a tool runs (broken rules file, unwritable
database, unreadable input) the call is blocked and the message says how to disable the hook.
Errors on other events never stop the agent. A broken rules file counts as enforce mode.

## Other agents

    echo '{"agent":"my-agent","model":"m","session":"s","tool":"shell",
           "args":{"command":"ls"},"cwd":"/work"}' | tripline hook generic

Exit 0 allows, exit 2 blocks (reason on stderr). Invalid input blocks. There is no result or
claim checking here: the caller reports calls only.

## Claim checking

This is **not hallucination detection**. It is a short list of fixed patterns:

- "tests / build / lint pass" when no such command succeeded in the session, or the last one failed;
- "I created / edited `FILE`" when no successful write is recorded and the file does not exist.

A finding is recorded as `kind=claim`, `rule=unsupported-claim`, `decision=warn`, with the sentence
and the evidence. Nothing is blocked. It favours silence: it says nothing about questions, plans,
conditions, negations, quotes or code; when a command's exit status is hidden (`| tail`, `|| true`,
`;`, background runs); when some other command might have run the check (a script, `make`,
`docker`); or, for "never ran", when the session was not observed from its start (hooks installed
mid-way, resumed sessions). English only. Expect missed claims; a passing check is not evidence that
the reply is true.

## Limits

- This checks what the agent **asks** to do. It is not a sandbox. Shell analysis catches the plain
  forms of a write; variables, encodings, generated scripts, aliases, editors, or a program that
  writes the files itself get through. Self-protection stops accidents and casual tampering, not a
  determined agent running as your user. It can also delete or edit the installed Python package.
- Claude Code treats a hook that cannot start (missing interpreter) or that exceeds its timeout
  (30 s) as a non-blocking error: the call proceeds.
- Secrets are masked by pattern before storage; treat the database as sensitive.
- Each hook call starts a Python process: about 70 ms (median of 20 runs on the development
  laptop, small database). Every matched tool call pays it twice (before and after).

## Verified and assumed

Checked against <https://code.claude.com/docs/en/hooks> (December 2026): event names, the stdin
fields used, `PostToolUseFailure` for failed tools, the Bash `tool_response` object, exit code 2
on `PreToolUse`, the settings.json structure, timeouts in seconds, and `CLAUDE_PROJECT_DIR`.

Assumed, not documented there: the transcript's JSONL layout (used for the model name, and for the
reply only if `last_assistant_message` is absent) and the `systemMessage` output field used to
tell you about claim findings. Not yet run inside a live Claude Code session.
