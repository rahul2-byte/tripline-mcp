# Live MCP gateway (`tripline wrap`)

`tripline wrap` sits between a coding agent and one MCP server. The agent starts it as its MCP server; it starts the
real server, relays the stdio JSON-RPC both ways, records what happens, and answers blocked calls itself.

## Connect an agent

    tripline wrap --print-config -- npx -y @modelcontextprotocol/server-filesystem /path/to/project

prints an `mcpServers` snippet (Cursor `.cursor/mcp.json`, Claude Desktop, and other clients that use that format) and a
`claude mcp add` line for Claude Code. For Codex, put the same command and args in `~/.codex/config.toml`:

    [mcp_servers.server-filesystem]
    command = "/absolute/path/to/tripline"
    args = ["wrap", "--name", "server-filesystem", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"]

Only stdio servers are supported.

## Options

| Option | Meaning |
|---|---|
| `--name NAME` | Server name in events and pins. Default: derived from the command, without the version. Set it for `docker run`, `uv run --directory`, and other commands where the derived name would be meaningless. |
| `--agent NAME` | Default: `clientInfo.name` from the MCP handshake. |
| `--model NAME` | MCP does not tell a server which model is calling, so this is `unknown` unless you set it. |
| `--rules FILE` | Rules YAML (`mode`, `allow_tools`, `deny_tools`, `workspace`, `allow_paths`, `deny_paths`, `deny_commands`, `secrets`, `outside_workspace`). |
| `--workspace DIR` | Writes outside it are flagged, and relative paths in a call's arguments are resolved against it. A relative `DIR` is resolved against the gateway's working directory. Default: the gateway's working directory, which is whatever the agent starts it in, so set it in agent configs. |
| `--db FILE` | Default `$TRIPLINE_HOME/live.db`, else `~/.local/state/tripline/live.db`. |
| `--monitor` | Record only; never block. |
| `--allow-changed-tools` | Record changed tools but do not block them. |
| `--repin` | Accept the server's current tools as the new pins. |
| `--list-timeout S` | How long to wait when the gateway has to ask the server for its tools (default 30). |

## What it does

- **Records** (source `gateway`): session start (agent and version), tool lists, every `tools/call` with its
  arguments, results, errors, session end. Secrets are masked by pattern before storage.
- **Blocks** a call that breaks a rule. The agent gets a tool result with `isError: true` naming the rule and reason;
  the server never sees the call.
- **`unknown-tool`**: a call to a tool the server never listed. If the agent has not asked for the list, the gateway
  asks the server itself.
- **`invalid-arguments`** (warning only): arguments that do not match the tool's `inputSchema`.
- **`secret-in-result`** (warning only): a result that looks like it contains a secret.
- **`description-changed`**: see below.

## Pinned tools

The first tool list seen for a server name is trusted and saved in `pins.json` next to the database (description and
input schema hashes) — all of its pages, however many `tools/list` requests that takes, written once when the last
page arrives; an interrupted first listing persists nothing. That is the only thing trusted on first use: a tool
that appears or changes in any later listing of the same session (after `notifications/tools/list_changed`, or when
the gateway re-asks for the list) is treated exactly as in a later session. It is recorded as `description_changed`
(severity `high` if the text reads like instructions to the model, else `medium`) and calls to it are blocked. Review
the event, then run once with `--repin` (add it to the agent config, start the agent, remove it) to accept. Deleting
`pins.json` forgets every pin.

## Failure behaviour

In enforce mode, what cannot be checked is not forwarded:

- if evaluating or logging a call raises, or `pins.json` cannot be read, the call is blocked (`gateway-error`);
- a line from the agent that is not valid UTF-8 JSON, or has duplicate keys, is answered with a JSON-RPC error;
- a command argument of 20,000 characters or more, or nested too deeply, is blocked (`unchecked-arguments` or `unchecked-command`), because
  the rules do not inspect it.

In monitor mode these are recorded and forwarded. Text the server prints on stdout that is not JSON goes to stderr, in
both modes. A bare carriage return inside a line is replaced by a space (the only change made to forwarded bytes, apart
from removing blocked calls from a batch).

Exit codes: `0` the agent disconnected, `1` the server exited on its own (pending requests get a JSON-RPC error),
`2` bad options or the server could not be started, `130` SIGINT, SIGTERM or SIGHUP (the server's process group is
killed).

## Limits

- **It sees only MCP traffic through this server entry.** An agent's built-in tools (shell, file edits, web) and other
  MCP servers are invisible to it.
- **It is a guardrail, not a sandbox.** It judges what a call asks for, not what the server then does. A server can
  read files or open connections on its own, and a command pattern can be worked around. For kernel-enforced limits,
  run the server under a policy (`docs/ENFORCE.md`).
- **A changed description still reaches the model.** Tool lists are relayed unchanged; only calls to the changed tool
  are blocked. A poisoned description could steer the model into using *other* tools.
- **Trust on first use** cannot detect a server that was already malicious the first time.
- Pins cover descriptions and input schemas, not titles, annotations, output schemas, prompts, resources or server
  instructions.
- `resources/*`, `prompts/*` and sampling are relayed but not recorded or checked (their errors are recorded).
- Secret detection is by pattern and will miss some. Treat the database as sensitive.
- Very long unbroken runs of letters and underscores (tens of thousands of characters) make secret redaction slow, and
  the message waits for it.
