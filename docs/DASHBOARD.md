# Dashboard (`tripline ui`, TRIP-31)

A local web page over the live event database and recorded runs. Standard library only; no build step, no CDN.

```bash
tripline ui                      # prints http://127.0.0.1:7321/?token=<random per run>
tripline ui --demo --open        # scripted example, temporary database
tripline ui --db PATH --runs runs other-runs --port 8000
```

| flag | default | |
|---|---|---|
| `--port` | 7321 | port on 127.0.0.1 (0 picks a free one) |
| `--db` | `$TRIPLINE_HOME/live.db`, else `~/.local/state/tripline/live.db` | event database; created if missing |
| `--runs DIR ...` | `./runs` | each directory, and its direct subdirectories, holding `findings.json` or `trace.json` |
| `--open` | off | open the browser |
| `--demo` | off | replay a script into a temporary database; refused together with `--db` |

Pages: Live (totals, activity chart, feed with pause and filters, event detail), Agents & models, Sessions (timeline),
Recorded runs (ranked findings), How it works (including what each rule means and the limits).

## API
All `GET`, JSON. Every request — the page, the static files, every endpoint below and the stream — must carry
the token from the startup URL, as `?token=...` or an `Authorization: Bearer <token>` header; anything else gets
403. The token is random per run, printed once by `tripline ui`, compared in constant time (SHA-256 digests with
`hmac.compare_digest`), and never written to the logs or the database.

| path | |
|---|---|
| `/api/events?after=&limit=&newest=1` | oldest first; filters `session source kind agent model server decision severity`; `limit` is capped at 2000 |
| `/api/events/<id>` | one event |
| `/api/sessions` | newest first |
| `/api/stats?window=15m\|1h\|24h\|all` | totals and groups from `Store.stats`, activity buckets, usage by agent/model/server/tool, `demo`, `database` |
| `/api/runs`, `/api/runs/<id>` | recorded runs; findings and a trace summary |
| `/api/stream?after=` | server-sent events; `id:` is the event id, so a reconnect with `Last-Event-ID` resumes. Without either, only new events |

## Security
The data comes partly from MCP servers that may be hostile.

- Binds 127.0.0.1 only; every request needs the per-run token from the printed startup URL (see above), checked
  before anything else, so another local user or process that can reach the port cannot read the events.
- Rejects any `Host` other than `127.0.0.1:<port>` or `localhost:<port>` (DNS rebinding).
- `GET` only; no CORS headers; strict Content-Security-Policy without inline script or style.
- Static files come from a fixed table, so request paths never reach the file system. Run directories are
  addressed by an id and may not leave their `--runs` directory through symlinks.
- The page builds DOM nodes and sets text; it never parses event strings as HTML. It reads the token from a
  `<meta name="tripline-token">` tag that the server embeds in the page it serves (only to a request that
  already presented the token) and appends it to its own fetches and the event stream.

## Limits
- The feed, a session timeline and a findings list show at most 300 rows. "Agents & models" shows the top 50 per group.
- Activity and per-tool usage are counted in memory from the database; the first request after start reads it all.
- The tool name is not a feed filter (the store has none).
- `detail.args` (or `arguments`, `input`, `claim`) and `detail.reason` are shown in the event detail when a producer
  stores them; the full record is always available there.
