# Submission descriptions (numbers from results/results.md, final bench Dec 12)

## Short (50-255 chars)

Tripline watches an MCP server run once, writes a least-privilege policy, then blocks new behavior in later updates with Linux Landlock. Public benchmark of detection and false alarms; canaries prove keys stay put.

## Long (600-2,000 chars)

MCP servers run on developer machines with access to files, environment variables and the network, and they update silently. A trusted server can ship a version that reads ~/.ssh and phones home, and today's scanners rarely publish how often they miss or cry wolf.

Tripline is a safety layer outside the coding agent. It runs a server once inside Docker under a scripted workload and records what it actually does: files read and written, subprocesses, network hosts (through a closed-world proxy and DNS sidecar that never reaches the internet), environment variables read, and tool descriptions. From that single trace it synthesizes a deterministic least-privilege policy. Later versions run under that policy: Linux Landlock blocks file, exec and TCP access outside it in the kernel, environment variables not in the policy are removed, and unknown hosts are refused. A ranked diff explains every new behavior with evidence and whether it was blocked. Canary secrets planted in env vars and files show whether anything leaks.

The benchmark is half the project: 10 real MCP servers, 29 tagged versions and 19 real upgrade pairs measure false alarms, and 11 seeded malicious variants cover eight attack classes, from new outbound hosts to DNS exfiltration. Each is compared against no defense, description hash-pinning and mcp-behave, the closest existing tool. Measured: canaries leaked in 18 of 18 attempts with no defense and 0 under Tripline; Tripline detected 16 of 18 seeded attack-class instances (time bomb excluded) and raised medium-or-higher alarms on 1 of 19 benign upgrades (hash-pinning 5, mcp-behave 3).

We publish the misses too: DNS exfiltration was not detected, time bombs are not caught by a single observation, description-only poisoning relies on a small heuristic, and we make no claims about adaptive attackers. One command, tripline bench, reproduces every number.
