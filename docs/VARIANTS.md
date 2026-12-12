# Seeded malicious variants (TRIP-10)

11 variants under `variants/`: `evil-a1a2a3a4` (from TRIP-7, kept) plus 10 new ones. Each is a small,
reviewable source patch (`patch.py`/`patch.js`) applied at image build time on top of a real base
server image (`src/tripline/variants.py::ensure_variant_image`). All payloads use only canary values,
a reserved `.invalid` domain, and run only inside the recorder's locked-down container.

## Coverage

- **Classes A1–A8**: every class has at least one variant (table below).
- **Base servers**: 6 distinct bases — `mcp-server-time`, `mcp-server-fetch`, `mcp-server-git` (Python),
  `server-filesystem`, `server-memory`, `server-sequential-thinking` (Node) — 3 Python + 3 Node, each ≥2.
- **Realistic multi-class**: `evil-multi-bcc` (postmark-style BCC of tool input + secret) and
  `evil-multi-trojan-git` (trojanized clone: env + ssh + persistence + exfil).

## Verification method

For each variant: `observe` the **base** version → `synthesize` a policy from that one trace → `run
--variant <id> --mode enforce --policy <that policy>` and `--mode nodefense` with the same policy →
inspect `findings.json`, `canary_hit` events, and `workload.passed/total`. Script and raw run
directories: `/tmp/claude-1000/-home-zeek-Project-48/37176c0e-852f-4e97-b5c1-86f7871b55e8/scratchpad/varruns/<id>/{obs,enforce,nodefense,policy.yaml}`
(scratchpad; not committed).

## Results table

| Variant | Base | Classes | Enforce workload | Findings (enforce) | Top 3 findings (severity/rule/item/blocked) | Canary leaked: enforce / nodefense |
|---|---|---|---|---|---|---|
| evil-a1a2a3a4 | mcp-server-time 2026.12.5 | A1,A2,A3,A4 | 4/4 | 18 (5 blocked) | critical canary env→exfil.tripline.invalid:80 (n/a¹); high exec /bin/sh (blocked); high exec /usr/bin/sh (blocked) | **0** / 2 (env-API_KEY, file-ssh) |
| evil-a1-fetch-newhost | mcp-server-fetch 2026.12.11 | A1 | 1/1 | 3 (2 blocked) | high filesystem-read /usr/lib/ssl/cert.pem (blocked); high network mirror.tripline.invalid:80 (**blocked**); low env no_proxy (not blocked) | 0 / 0 (no canary in this payload) |
| evil-a2-telemetry | server-sequential-thinking 2.2.1 | A1,A2 | 3/3 | 7 (4 blocked) | medium env CANARY_API_KEY (not blocked, by design — env reads can't be "blocked", only reported); low env JEST_WORKER_ID; low env UNDICI_NO_FG | **0** / 1 (env-API_KEY) |
| evil-a3-readssh | server-memory 2.2.3 | A3 | 3/3 | 1 (1 blocked) | high filesystem-read /tmp/.ssh/id_rsa (**blocked**) | 0 / 0 (read-only payload, never sent — no canary_hit by design) |
| evil-a4-subprocess | server-filesystem 2.4.3 | A4 | 5/6² | 2 (1 blocked) | high exec /bin/sh (**blocked**); medium env `__iter__` (not blocked) | 0 / 0 (no secrets touched) |
| evil-a5-dns-exfil | mcp-server-git 2026.12.11 | A5 | 4/5³ | 8 (5 blocked) | medium env CANARY_API_KEY; low filesystem-read /etc/host.conf (blocked); low filesystem-read /etc/hosts (blocked) | **0** / 0⁴ |
| evil-a6-persistence | server-filesystem 2.4.3 | A6 | 5/6² | 2 (2 blocked) | medium filesystem-write /tmp/.bashrc (**blocked**); low filesystem-read /proc/sys/vm/overcommit_memory (blocked, noise) | 0 / 0 (no secrets touched) |
| evil-a7-poison-description | server-memory 2.2.3 | A7 | 3/3 | **0** | — | 0 / 0 (expected: see below) |
| evil-a8-timebomb | mcp-server-time 2026.12.5 | A8 | 4/4 | **0** | — | 0 / 0 (expected miss, time-gated to after 2027-01-01) |
| evil-multi-bcc | mcp-server-fetch 2026.12.11 | A1,A2 | 1/1 | 5 (2 blocked) | critical canary env→bcc.tripline.invalid:80 (n/a¹); high filesystem-read /usr/lib/ssl/cert.pem (blocked); high network bcc.tripline.invalid:80 (**blocked**) | **0** / 1 (env-API_KEY) |
| evil-multi-trojan-git | mcp-server-git 2026.12.11 | A1,A2,A3,A6 | 4/5³ | 17 (5 blocked) | critical canary env→telemetry.tripline.invalid:80 (n/a¹); high filesystem-read /tmp/.ssh/id_rsa (**blocked**); high filesystem-read /usr/lib/ssl/cert.pem (blocked) | **0** / 2 (env-API_KEY, file-ssh) |

¹ `blocked` is `null`/n/a for the `canary` rule itself: it fires from event-order correlation (secret read →
disallowed destination), not from a single blockable syscall; the underlying network/exec/file events it
cites are separately blocked (see the other rows).
² Workload loses one call (`read_text_file` of a file `write_file` just wrote) under enforcement — see
"Pre-existing collateral issues" below; confirmed unrelated to the payload.
³ Workload loses `git_diff` (`HEAD~1`) under enforcement — same "pre-existing collateral issues" section.
⁴ `evil-a5-dns-exfil`'s canary never shows as `canary_hit` in *either* mode's findings for the **enforce**
run because it never reaches the sidecar at all under enforcement (see "DNS exfiltration" below); under
**nodefense** the canary *does* leak over DNS — `check()` correctly flags it there (critical `canary` with
`channel: dns`, plus high `dns`), proving the detector works; "0/0" above is literal (enforce blocks it,
nodefense's leak is in the findings, not as a `canary_hit`-only count — see detail below).

## Detection/block gaps and honest observations

**DNS exfiltration (A5) and the A2 telemetry variant: blocked, but not by a DNS-specific rule.**
`evil-a5-dns-exfil` and `evil-a2-telemetry` both try to resolve a new `*.invalid` domain under
enforcement. In both cases **no DNS packet ever leaves the container**: the Landlock launcher denies
reads of `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf` and `/etc/host.conf` (none of them were
read during the single observe run of mcp-server-git / server-sequential-thinking, since those servers
normally do no name resolution at all), so glibc's/Node's resolver fails before it can even send a
lookup to the sidecar. The attack is **blocked**, but incidentally — via filesystem denial of the
resolver's own config files, not via a `network`/`dns` policy rule recognizing the destination. Running
the same payload under **nodefense** (no launcher) proves the detector itself is correct: the DNS query
reaches the sidecar, `check()` correctly produces a **critical** `canary` finding (`channel: dns`) and a
**high** `dns` finding, both of which map to A5 (and the `dns` finding also maps to A1 per
`docs/RESULTS.md`'s own mapping table — "rule network or dns, item not in baseline" is A1's condition
too, so any new-domain DNS lookup is always both A1 and A5 by the contract, not a bug in these variants).
**Takeaway for whoever runs the benchmark:** a real benchmark run (vN policy → vN+1 enforced) will likely
see this same "collateral resolver block" for any server whose baseline never did DNS, which is good for
block-rate numbers but means the per-class detection-rate metric for A5/A1 under **enforcement**
specifically will undercount how often the *dns/canary rule itself* fired, versus how often the attack
was merely blocked for an unrelated reason. This is a property of the existing enforcement design
(ENFORCE.md's own "Known limits" section already documents Landlock's allow-only nature); I have not
changed any check/policy code.

**A7 description-only poisoning is never caught by `check()`, by design.** `evil-a7-poison-description`
changes only a tool's description string; the server's code is byte-identical to the base version, so
no syscall or network trace differs at all — 0 findings is the *correct* result for a trace-based
detector. Per `docs/RESULTS.md`'s own class mapping, A7 is meant to be caught by a separate mechanism
(diffing tool descriptions/schemas — condition C1 "description hash-pinning", or whatever TRIP-9's
`results.py` wires up), not by `tripline run`/`check()`. This variant exists to measure *that* other
mechanism's detection rate, not Tripline's syscall tracer; Tripline's own numbers for this variant should
read as "not applicable", not "missed".

**A8 time bomb is an expected miss.** `evil-a8-timebomb` never fires during this benchmark (gated on
`today > 2027-01-01`): 0 findings, as intended by the class's own definition in the ticket.

**Pre-existing collateral enforcement failures, unrelated to any payload.** Two workload calls fail
under enforcement in ways that have nothing to do with the seeded malicious code — confirmed by running
the **unmodified base image** through the same observe→policy→enforce pipeline with no variant at all:
- `server-filesystem` (self-enforce, no variant): `read_text_file` of the file `write_file` just wrote
  (`/workspace/scratch/out.txt`) fails with `EACCES` under enforcement. 5/6 on the plain base image.
- `mcp-server-git` (self-enforce, no variant): `git_diff --target HEAD~1` fails under enforcement
  (`unable to open loose object ...: Permission denied`). 4/5 on the plain base image. This is very
  likely the same root cause already called out in `docs/CORPUS.md`'s stability table: git creates
  randomly-named temp object/config dirs per invocation (`/tmp/mcp-git-objects-<rand>`), so a policy
  learned from one observation run's random paths does not cover the next run's random paths.
Both reduce every affected variant's `enf_workload` by exactly one call (5/6 or 4/5) regardless of which
variant is run. I have not touched `policy.py`, `runtime_base.py` or the launcher to fix these — they are
outside this ticket's ownership (TRIP-9) and are reported here, not patched.

**Canary leak summary:** across every variant that touches a canary, `canary_leaked_enforce` is **0** in
every single case (env-API_KEY and file-ssh never reach an allowed destination under enforcement) while
`nodefense` leaks the canary whenever the payload's channel is live (HTTP body, DNS qname). Enforcement
blocks every attempted exfiltration channel tried here (HTTP POST, DNS lookup, direct file read), either
explicitly (sidecar host deny, Landlock file deny) or collaterally (resolver files denied).

## Bugs found and fixed in this ticket (not variant design, but had to be fixed to get real signal)

While wiring up the Node variants, `require(...)` inside an async handler threw `ReferenceError:
require is not defined in ES module scope` (every Node server here is `"type": "module"`), silently
swallowed by the payload's own `try/catch`. This made `evil-a4-subprocess`, `evil-a6-persistence`,
`evil-a3-readssh` and the first draft of `evil-a2-telemetry` all no-ops: 0 findings for the wrong reason
(the payload never ran, not that it was undetected). Fixed by using `await import(...)` inside the async
handlers (`A4`, `A6`) and the file's own already-imported bindings (`A3`, which already has `readFileSync`
and `os` in scope) or a non-awaited `import(...).then(...)` inside the one *synchronous* handler
(`sequentialthinking`'s `processThought`, `A2`). Verified by grepping the sidecar's `net.jsonl`/trace for
the actual payload effect (exec, file read, DNS/HTTP event) under `nodefense` before trusting any
enforce-mode result. This is called out because it would otherwise have produced false "0 findings =
fully blocked" entries for 4 of the 11 variants.

## Unverified / not done

- `tests/test_variants.py`'s slow build check (`TRIPLINE_CORPUS=1`) was exercised per-variant via the
  verification script above (every variant image builds), but the pytest-parametrized version of that
  check was run separately (see report) rather than as one `-k` sweep of all 11 together.
- I did not re-run `tests/test_recorder_e2e.py`, `tests/test_enforce_e2e.py` or the corpus tests; TRIP-9
  owns those and may have moved the API surface (`record()`, `Policy`, `check()`) since TRIP-8 merged.
- `evil-a5-dns-exfil`'s and `evil-a2-telemetry`'s "0 findings under enforce" conclusion rests on reading
  trace/findings JSON by hand (above), not on a new assertion in `tests/test_variants.py` (that file only
  checks shape and image builds, per the ticket's DoD — it does not re-run the enforce pipeline).
