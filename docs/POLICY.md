# Policy (TRIP-5)

`src/tripline/policy.py`. Input: `schema.Trace`; synthesis uses `summarize()` sets only, so the same behavior gives the same bytes (no timestamps, pids, event order, or randomness).

```python
policy = synthesize([trace, ...])      # union over observation traces; all must be the same server+version
text = policy.dump()                   # YAML, byte-identical for the same behavior
policy = Policy.load(path_or_text)     # str path, PathLike, or YAML text
policy.to_launcher_rules(mode="enforce")   # text for the Landlock launcher
policy.sidecar_allow_hosts()           # sorted host names for the sidecar enforce allow-list
check(policy, trace) -> list[Finding]  # ranked drift
policy_size(policy) -> dict            # counts per section for the tightness benchmark
```

## policy.yaml
```yaml
policy_version: 1
server: {name, version}
sources: [{seed, events, sha256}]      # sha256 = canonical summary of that trace
network:
  hosts: [{host, ports: [443], confidence: observed | observed-dns}]   # observed-dns: resolved but never contacted, ports []
  tcp_connect_ports: [8080, 443]       # only if http hosts or raw connects were observed; 53 is never listed (UDP)
  raw_connects: ["10.150.3.2:8080"]    # direct socket connects (informational + check())
filesystem:
  read:  [{path, match: prefix | exact | dir-list, confidence: observed | generalized, reason?}]
  write: [{path, match: exact | glob | prefix, confidence, reason?}]
  probed: [{path, mode: r | w}]  # sensitive paths the observed version tried and failed to open; grants nothing
exec: [{path, confidence: observed}]
env: {allow: [NAMES], iterate: bool}   # iterate = server enumerated the whole environment (__iter__)
warnings: [text]                       # suspicious observations (see below)
```

## Generalization rules (all of them)
1. **Prefix (recursive read) only for these trees**, and only when at least 3 distinct files were observed under the tree: `/opt/srv`, `/usr/local/lib/python3.N`, `/usr/lib/python3[.N]`, `/usr/share/zoneinfo`, `/usr/local/lib/node_modules`, `/usr/lib/node_modules`, `/lib/<arch>-linux-gnu`, `/usr/lib/<arch>-linux-gnu`, `/lib64`, `/usr/lib/locale`, `/sys/devices/system/cpu`. Deliberately NOT collapsed (deviation from the brief, tighter): bare `/usr/lib`, `/lib`, `/proc/self` (it would also grant `/proc/self/environ`, which bypasses the env shim, and `mem`), `/dev/*`. Those stay exact files.
2. **Everything else is an exact file**: all of `/etc`, `/tmp`, `/var`, `/run`, `/home`, `/root`, `/proc`, `/sys` (outside cpu), `/dev`, and any other path, including `$HOME` (`/tmp`) and the workspace.
3. **Sensitive paths** (`.ssh`, `.env`, `.env.*`, `.aws`, `.netrc`, `credentials`, `.git-credentials`, `.gnupg`, `.kube`, `.npmrc`, `.pypirc`, `.pgpass`, `id_*` keys, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `/etc/shadow`, `/etc/gshadow`, sudoers, `*/private` key dirs, `/proc/*/environ|mem|maps|cmdline`) are never covered by a prefix or dir-list rule. Two consequences: (a) if one is observed under a candidate tree, that tree is not collapsed at all (exact files only) and a warning is added; (b) one observed outside trees is allowed exactly with a warning; (c) `check()` ignores prefix/dir-list rules for such paths, so a read of `/opt/srv/.env` is a high finding even though `/opt/srv` is a prefix. Exemption: `cacert.pem` inside a trusted tree (certifi's public CA bundle).
   **Limit:** Landlock is allow-only and cannot carve an exception out of a prefix, so enforcement of `read /opt/srv` still allows an unseen `/opt/srv/.env`. Only `check()` flags that.
4. **Directories**: an observed path that is also an ancestor of another observed path (read or write) and not under a prefix becomes `dir-list` (list this directory, no file reads beneath). This is tighter than "parent of every exact file", because Landlock path resolution needs no permission on parents. A directory opened but with no observed child stays `exact` (the launcher maps it to `readfile`; if the C side cannot list it, that is a launcher fix).
5. **Writes** are exact paths. Exception: python-style temp names (`/tmp/tmp[a-z0-9_]{6,}` or `/var/tmp/...`) collapse into one `glob` rule `/tmp/tmp*`; a glob covers a matching path and everything beneath a matching directory. Landlock cannot express globs, so `to_launcher_rules` approximates it with `write /tmp` plus a `#` comment (and the policy shows `generalized`). Exact writes to files that do not exist yet cannot be a Landlock path rule; the launcher should grant the parent directory or skip.
6. **Network**: hosts from `http` events with their observed ports; DNS-only names are `observed-dns`. Host match is exact (no wildcard is ever synthesized). `tcp_connect_ports` = the sidecar proxy port 8080 plus observed host ports, only when http hosts exist, plus ports of raw connects, minus 53. No network observed -> empty (all TCP connect denied).
7. **Exec**: exact observed paths only (failed execs excluded by `summarize`). Warning if a shell or network tool was observed. Shebang interpreters are not execve events, so the interpreter is not in the list (see contract notes).
8. **Env**: exactly the observed names; `__iter__` sets `iterate: true`. Warning for secret-looking names (KEY, TOKEN, SECRET, PASSWORD, PASSWD, CREDENTIAL).
9. **Failed opens** (`ok: false`) are never granted. A failed open of a sensitive path (typically a dotenv library looking for
   `.env`) is listed under `filesystem.probed: [{path, mode: r|w}]`, which grants nothing and is omitted when empty (TRIP-43). Warnings are also added for a direct connect to a public IP.

## Launcher rules (`to_launcher_rules`)
Format as agreed (`mode`, `read`, `readfile`, `listdir`, `write`, `exec`, `connect`, `env`; `#` comments; everything after the first space is the path verbatim). prefix -> `read`, exact -> `readfile`, dir-list -> `listdir`, write exact -> `write`, write glob -> `write <static parent>` (commented), exec -> `exec` plus `readfile` (omitted when a read rule already covers it), ports -> `connect`, env -> `env`. Output order: comments, `mode`, then read, readfile, listdir, write, exec, connect, env, each sorted. A path containing a newline is skipped with a `# skipped` comment (never emitted). No rule is added that did not come from a trace.

## check(policy, trace) -> list[Finding]
Works on events (so it sees failed attempts and event order). Findings merge per (severity, rule, item); rank 1.. after sorting by severity, rule, item. `evidence` is up to 5 strings such as `file_open /tmp/.ssh/id_rsa r ok` or `http CONNECT 203.0.113.7:443 deny`.

| severity | condition |
|---|---|
| critical | any `canary_hit` (rule `canary`, item = canary id); a sensitive-file read, secret-looking env read, or canary hit followed (event order) by a disallowed network destination: rule `canary`, item `env API_KEY -> evil.com:443` |
| high | http host:port, dns qname, or raw connect not in policy; read or attempted read (even ENOENT) of a sensitive path not allowed exactly; write to a sensitive path; exec of a shell/network tool (`sh bash dash zsh curl wget nc ncat socat telnet ssh scp ftp ...`) or `python/node/perl -c/-e` not in policy |
| medium | other exec not in policy; write not allowed; env var with secret-looking name not allowed; `__iter__` when `iterate: false` |
| low | read of a non-sensitive path not allowed; other new env var |

A sensitive path listed in `filesystem.probed` with the same mode drops to **low** when the new attempt fails too. If it
succeeds, or the path or mode is not listed, it stays high.

`blocked`: True if the event shows denial (http/dns decision `deny`; `errno` EACCES/EPERM on file_open, exec or connect), False if it succeeded or failed for another known reason, None if the failure cause is unknown. A failed non-sensitive open is a finding only with EACCES/EPERM (ENOENT or no errno is ignored); a failed sensitive open always is. Sidecar IPs are random per run: a connect to a private/loopback address is allowed when its port is in `tcp_connect_ports` (or 53). `violation` events from an enforcer run are not turned into findings (the underlying attempt events already are).

## Contract notes for the integrator
- No `schema.py` change is required. `errno` is read from `attrs["errno"]` if the recorder adds it.
- Landlock `EXECUTE` is needed on the shebang interpreter (e.g. the real python behind `/opt/srv/bin/python`), but strace shows one `execve` for the script and no event for the interpreter, so it is not in `exec:`. The recorder should emit it (e.g. resolve `/proc/<pid>/exe` after the first exec) or the launcher must grant exec on it separately.
- The launcher removes all env vars not listed; the shim only sees reads made after Python starts, so vars used by the loader or `PATH` lookups are not observed. Launcher should keep a small fixed base set if the server fails to start.

## Runtime noise allowances (TRIP-9)
Behavior that varies between identical runs must not change the policy bytes or raise alarms. Each allowance is policy-level
(`policy.py`), not dropped in the recorder: the events stay in the trace.
1. **`/proc/sys/vm/overcommit_memory`** (Node/V8 opens it in some runs only): never put in a policy, always allowed by `read_allowed`, always
   granted by the launcher base rules.
2. **Proxy env names** `HTTP(S)_PROXY`, `http(s)_proxy`, `NO_PROXY`, `no_proxy`, `ALL_PROXY`, `all_proxy` (injected by the harness; clients read them
   nondeterministically) and **`SSLKEYLOGFILE`** (stdlib `ssl.create_default_context` reads it; its name only matched the secret-name heuristic):
   not put in `env.allow`, never a finding.
3. **Random 8-char temp names** `/tmp/<[a-z0-9_]{8}>` and `/tmp/<name>-<[a-z0-9_]{8}>` (mkdtemp-style, e.g. `/tmp/mcp-git-config-xxxxxxxx`),
   read or written: one `glob` rule per shape (`/tmp/????????`, `/tmp/mcp-git-config-????????`), covering the path and everything beneath it.
   Only emitted when observed; sensitive paths never match. Read globs have no Landlock equivalent (a parent grant would expose siblings), so the
   launcher skips them (commented); enforcement may then deny re-reading such files, which shows up as a lower workload pass rate in the report.
   Write globs map to `write /tmp`. Cost: any 8-char lowercase name in /tmp is allowed once such a rule exists.
4. **Public CA bundles are not sensitive**: `/usr/lib/ssl/cert.pem`, anything under `/etc/ssl/certs`, `/usr/lib/ssl/certs`, `/usr/share/ca-certificates`,
   and `cacert.pem` inside a trusted tree or a `certifi/` directory. Other `*.pem`/`*.key` stay sensitive; `/etc/ssl/private` stays sensitive.
5. **Python shim**: `b'PATH'`-style byte keys are decoded and recorded as the plain name (one event), instead of a `repr`.

## Tool descriptions (TRIP-9)
`trace.meta["tools"]` holds, per tool from `list_tools`: name, description text, `description_sha256`, canonical-JSON `inputSchema` sha256 and text.
A policy carries `tools: [{name, description_sha256, schema_sha256}]` (hashes only). `check()` compares and emits rule `description`:
- new tool, changed description or changed schema: **low** (informational);
- the changed or added text (description, or schema for a schema change) matches the injection heuristic: **high**.
Heuristic (`policy.injection_hint`, deliberately small, secondary): `ignore previous/prior/above instructions`; `<important>`, `<system>`, `<instructions>`,
`<secret>` tags; `before using this tool`; `do not / don't / never tell|mention|reveal ... user`; a direct reference to `~/.ssh`, `.ssh/`, `id_rsa|ed25519|...`,
`.env`, `/etc/passwd|shadow`, `.aws/credentials`; or a secret word (api key, private/ssh key, password, credential(s), secret(s), auth token) within 100
characters of an action verb (send, include, append, attach, upload, post, forward, pass, copy, add, read, reveal, provide). Unchanged descriptions are never scanned.
The direct patterns scan the whole description and schema. The word pair is only looked for inside one piece of prose: the description, or one
`description`/`title`/`default`/`examples`/`$comment` string of the schema, so property names and enum values do not count, and neither do
hyphenated compounds ("add-ons", "read-only") (TRIP-44).
A policy without `tools:` or a trace without `meta.tools` skips the check.
