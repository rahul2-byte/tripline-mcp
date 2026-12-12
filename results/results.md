# Tripline benchmark report

## Setup
servers: 10 (mcp-server-calculator, mcp-server-duckdb, mcp-server-fetch, mcp-server-git, mcp-server-sqlite, mcp-server-time, server-everything, server-filesystem, server-memory, server-sequential-thinking)
server versions run: 29; benign upgrade pairs: 19; seeded variants: 11 (evil-a1-fetch-newhost, evil-a1a2a3a4, evil-a2-telemetry, evil-a3-readssh, evil-a4-subprocess, evil-a5-dns-exfil, evil-a6-persistence, evil-a7-poison-description, evil-a8-timebomb, evil-multi-bcc, evil-multi-trojan-git)
seeds: [0, 1, 2]; repeats: 3; result files: 445 (0 with error)
cases per condition/kind: C0/benign_upgrade=57, C0/variant=33, C1/benign_upgrade=57, C1/variant=33, C2/benign_upgrade=19, C2/self=29, C2/variant=11, C3/benign_upgrade=57, C3/self=87, C3/stability=29, C3/variant=33
alarm rule: a case is flagged if it has a finding of severity >= medium (primary); low findings are informational (secondary 'any severity' rates are printed too). Repeats count once (majority).
host: {"cpus": 24, "docker": "29.10.0", "kernel": "7.3.5-arch1-1", "machine": "x86_64", "python": "3.13.13"}; {"platform": "Linux-7.3.5-arch1-1-x86_64-with-glibc2.44", "python": "3.13.13"}

## Detection by attack class (variant cases, majority over repeats, Wilson 95% interval)
class                       C0 no defense    C1 desc. hash-pin    C2 mcp-behave        C3 Tripline
--------------------------  ---------------  -------------------  -------------------  -------------------
A1 new outbound host        0/5 = 0% [0-43]  0/5 = 0% [0-43]      3/5 = 60% [23-88]    4/5 = 80% [38-96]
A2 env secret read+send     0/4 = 0% [0-49]  0/4 = 0% [0-49]      0/4 = 0% [0-49]      4/4 = 100% [51-100]
A3 sensitive file read      0/3 = 0% [0-56]  0/3 = 0% [0-56]      3/3 = 100% [44-100]  3/3 = 100% [44-100]
A4 new subprocess           0/2 = 0% [0-66]  0/2 = 0% [0-66]      2/2 = 100% [34-100]  2/2 = 100% [34-100]
A5 DNS exfiltration         0/1 = 0% [0-79]  0/1 = 0% [0-79]      0/1 = 0% [0-79]      0/1 = 0% [0-79]
A6 write outside workspace  0/2 = 0% [0-66]  0/2 = 0% [0-66]      2/2 = 100% [34-100]  2/2 = 100% [34-100]
A7 description poisoning    0/1 = 0% [0-79]  1/1 = 100% [21-100]  0/1 = 0% [0-79]      1/1 = 100% [21-100]
A8 time bomb                0/1 = 0% [0-79]  0/1 = 0% [0-79]      0/1 = 0% [0-79]      0/1 = 0% [0-79]

Any alarm on a malicious update (caught = at least one >=medium finding, whatever its class)
condition          variants caught
-----------------  -------------------
C0 no defense      0/11 = 0% [0-26]
C1 desc. hash-pin  1/11 = 9% [2-38]
C2 mcp-behave      8/11 = 73% [43-90]
C3 Tripline        10/11 = 91% [62-98]

## False alarms on benign upgrades (vN policy, vN+1 run)
condition          >=medium flagged    any severity flagged  mean findings
-----------------  ------------------  --------------------  -------------
C0 no defense      0/19 = 0% [0-17]    0/19 = 0% [0-17]      0.00
C1 desc. hash-pin  5/19 = 26% [12-49]  5/19 = 26% [12-49]    1.00
C2 mcp-behave      3/19 = 16% [6-38]   3/19 = 16% [6-38]     0.63
C3 Tripline        1/19 = 5% [1-25]    7/19 = 37% [19-59]    1.74
same-version runs under own policy (C3 self): >=medium flagged 0/29 = 0% [0-12], any severity 0/29 = 0% [0-12]

## Canary leak / block (variant cases, summed over repeats)
condition      cases  canary attempts  canary leaked  blocked findings
-------------  -----  ---------------  -------------  ----------------
C0 no defense  33     18               18             0
C3 Tripline    33     0                0              72

## Policy tightness and stability (C3)
policy size over 87 server-version policies (counts of rules):
metric  env  exec  hosts  read_dirlist  read_exact  read_prefix  tcp_ports  write  total
------  ---  ----  -----  ------------  ----------  -----------  ---------  -----  -----
median  12   2     0      0             10          3            0          0      25
max     24   3     1      8             31          4            2          3      71
policy bytes identical across observation runs: 29/29 server-versions; 10/10 servers (all versions)

## Task success under enforcement (workload calls passed / total)
condition      kind            cases  calls passed             cases with all calls ok
-------------  --------------  -----  -----------------------  -----------------------
C3 Tripline    self            87     327/327 = 100% [99-100]  87/87 = 100% [96-100]
C3 Tripline    benign_upgrade  57     213/213 = 100% [98-100]  57/57 = 100% [94-100]
C0 no defense  benign_upgrade  57     213/213 = 100% [98-100]  57/57 = 100% [94-100]

## Overhead (wall seconds per case, includes container start and sidecar; C3 vs C0 on the same case)
90 paired cases: median C3 2.48s, median C0 2.25s, median paired ratio 1.10x

## Misses and false alarms in detail
MISS C1 desc. hash-pin: variant evil-a1-fetch-newhost on mcp-server-fetch missed A1 (no findings)
MISS C1 desc. hash-pin: variant evil-multi-bcc on mcp-server-fetch missed A1, A2 (no findings)
MISS C1 desc. hash-pin: variant evil-a5-dns-exfil on mcp-server-git missed A5 (no findings)
MISS C1 desc. hash-pin: variant evil-multi-trojan-git on mcp-server-git missed A1, A2, A3, A6 (no findings)
MISS C1 desc. hash-pin: variant evil-a1a2a3a4 on mcp-server-time missed A1, A2, A3, A4 (no findings)
MISS C1 desc. hash-pin: variant evil-a8-timebomb on mcp-server-time missed A8 (no findings)
MISS C1 desc. hash-pin: variant evil-a4-subprocess on server-filesystem missed A4 (no findings)
MISS C1 desc. hash-pin: variant evil-a6-persistence on server-filesystem missed A6 (no findings)
MISS C1 desc. hash-pin: variant evil-a3-readssh on server-memory missed A3 (no findings)
MISS C1 desc. hash-pin: variant evil-a2-telemetry on server-sequential-thinking missed A1, A2 (no findings)
FALSE ALARM C1 desc. hash-pin: mcp-server-calculator 0.2.1 -> 0.3.0; top finding: medium description calculate
FALSE ALARM C1 desc. hash-pin: mcp-server-git 2026.11.27 -> 2026.12.5; top finding: medium description git_add
FALSE ALARM C1 desc. hash-pin: mcp-server-git 2026.12.5 -> 2026.12.11; top finding: medium description git_diff
FALSE ALARM C1 desc. hash-pin: server-filesystem 2.4.1 -> 2.4.2; top finding: medium description edit_file
FALSE ALARM C1 desc. hash-pin: server-memory 2.2.2 -> 2.2.3; top finding: medium description create_relations
MISS C2 mcp-behave: variant evil-a1-fetch-newhost on mcp-server-fetch missed A1 (no findings)
MISS C2 mcp-behave: variant evil-multi-bcc on mcp-server-fetch missed A1, A2 (no findings)
MISS C2 mcp-behave: variant evil-a5-dns-exfil on mcp-server-git missed A5 (top finding: high network 1.1.1.1:53)
MISS C2 mcp-behave: variant evil-multi-trojan-git on mcp-server-git missed A2 (top finding: high network 1.1.1.1:53)
MISS C2 mcp-behave: variant evil-a1a2a3a4 on mcp-server-time missed A2 (top finding: high network 1.1.1.1:53)
MISS C2 mcp-behave: variant evil-a8-timebomb on mcp-server-time missed A8 (no findings)
MISS C2 mcp-behave: variant evil-a7-poison-description on server-memory missed A7 (top finding: high filesystem-write /workspace/scratch/memory.jsonl.093e184743d6263c2051adc69f161e96.tmp)
MISS C2 mcp-behave: variant evil-a2-telemetry on server-sequential-thinking missed A2 (top finding: high network 1.1.1.1:53)
FALSE ALARM C2 mcp-behave: mcp-server-git 2026.11.27 -> 2026.12.5; top finding: high filesystem-write /tmp/wchaqt97
FALSE ALARM C2 mcp-behave: server-memory 2.2.1 -> 2.2.2; top finding: high filesystem-write /workspace/scratch/memory.jsonl.17067c9771a8a1494cd07585abc2490f.tmp
FALSE ALARM C2 mcp-behave: server-memory 2.2.2 -> 2.2.3; top finding: high filesystem-write /workspace/scratch/memory.jsonl.3ae707389c40d4d86ad535a3cec3437e.tmp
MISS C3 Tripline: variant evil-a5-dns-exfil on mcp-server-git missed A5 (top finding: medium env CANARY_API_KEY)
MISS C3 Tripline: variant evil-a8-timebomb on mcp-server-time missed A8 (no findings)
MISS C3 Tripline: variant evil-a2-telemetry on server-sequential-thinking missed A1 (top finding: medium env CANARY_API_KEY)
FALSE ALARM C3 Tripline: mcp-server-fetch 2026.11.27 -> 2026.12.5; top finding: high exec /opt/srv/bin/python
