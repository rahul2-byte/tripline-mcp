"""tripline CLI.

Exit-code contract (every subcommand):
    0   clean
    1   findings at or above the --fail-on threshold (default medium),
        or a failed workload call
    2   usage or environment error
    130 interrupted (Ctrl-C)
With --json, run and observe print one JSON document on stdout: the trace
path, findings path, findings, workload counts, and the exit code they
return; human-readable output moves to stderr. TRIPLINE_DEBUG=1 keeps the
traceback for handled errors instead of the one-line message.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

import yaml

from . import __version__, diff
from .policy import Finding

SEVERITY_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}
FAIL_ON = ("critical", "high", "medium", "low", "never")


# flags that only apply to a benchmark run, not to --report
_BENCH_RUN_DEFAULTS = {"servers": None, "variants": None, "repeats": 3, "seed": 0, "workers": 2,
                       "quick": False, "out": "results", "force": False}


class UsageError(Exception):
    """Bad input or a broken environment: one line on stderr, exit 2."""


def _debug() -> bool:
    return os.environ.get("TRIPLINE_DEBUG", "") not in ("", "0", "false")


def _load(path, fn):
    """Run a loader on a user-supplied file; any failure to parse it is a usage error."""
    try:
        return fn(path)
    except Exception as e:
        if _debug():
            raise
        raise UsageError(f"cannot read {path}: {type(e).__name__}: {e}") from e


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tripline", description=__doc__)
    p.add_argument("--version", action="version", version=f"tripline {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("observe", help="run a server under a workload in Docker and write trace.json")
    sp.set_defaults(func=_cmd_observe)
    _add_target_args(sp)
    sp.add_argument("--sidecar", action=argparse.BooleanOptionalAction, default=True,
                    help="run behind the network sidecar (default on)")
    sp.add_argument("--network", default="none",
                    help="docker network for the server when --no-sidecar (default none)")
    sp.add_argument("--json", action="store_true", help="print one JSON document on stdout, humans to stderr")

    sp = sub.add_parser("run", help="run a server under a policy (enforce) and write trace.json with violations")
    sp.set_defaults(func=_cmd_run)
    _add_target_args(sp)
    sp.add_argument("--policy", required=True, help="policy.yaml from `tripline policy`")
    sp.add_argument("--mode", choices=("enforce", "nodefense"), default="enforce",
                    help="enforce (default) applies the policy; nodefense records without it")
    sp.add_argument("--json", action="store_true", help="print one JSON document on stdout, humans to stderr")
    sp.add_argument("--fail-on", choices=FAIL_ON, default="medium",
                    help="exit 1 when a finding is at or above this severity (default medium)")

    sp = sub.add_parser("policy", help="synthesize policy.yaml from one or more traces of one server")
    sp.set_defaults(func=_cmd_policy)
    sp.add_argument("traces", nargs="+", help="trace.json files (same server+version; several traces are merged)")
    sp.add_argument("-o", "--out", required=True, help="policy.yaml to write")

    sp = sub.add_parser("diff", help="ranked list of new behavior in a trace versus a policy")
    sp.set_defaults(func=_cmd_diff)
    sp.add_argument("trace", nargs="?", help="trace.json (re-checked against --policy)")
    sp.add_argument("--policy", help="policy.yaml (needed with a trace)")
    sp.add_argument("--findings", help="findings.json written by `tripline run`")
    sp.add_argument("--json", action="store_true", help="print JSON instead of a table")
    sp.add_argument("--fail-on", choices=FAIL_ON, default="medium",
                    help="exit 1 when a finding is at or above this severity (default medium)")

    sp = sub.add_parser("bench", help="run the benchmark (default) or print a report from existing results (--report)")
    sp.set_defaults(func=_cmd_bench)
    sp.add_argument("--report", action="store_true", help="print the report from existing results and exit")
    sp.add_argument("--results", default=None, help="results dir for --report (default results/)")
    sp.add_argument("--md", help="also write the --report output to this markdown file")
    sp.add_argument("--servers", help="comma-separated catalog names (default all)")
    sp.add_argument("--variants", help="comma-separated variant ids (default all)")
    sp.add_argument("--repeats", type=int, default=3, help="enforcement/variant repeats (default 3)")
    sp.add_argument("--seed", type=int, default=0)
    sp.add_argument("--workers", type=int, default=2)
    sp.add_argument("--quick", action="store_true", help="1 observe per version, last pair only, 1 repeat")
    sp.add_argument("--out", default="results", help="results dir to write (default results/)")
    sp.add_argument("--force", action="store_true", help="rerun cases whose result file exists")

    sp = sub.add_parser("cleanup", help="remove containers and networks left by interrupted Tripline runs")
    sp.set_defaults(func=_cmd_cleanup)

    sp = sub.add_parser("rules", help="inspect the live rules used by `wrap` and `hook`")
    rsub = sp.add_subparsers(dest="rules_cmd", required=True)
    chk = rsub.add_parser("check", help="validate the rules files and print what applies")
    chk.add_argument("--rules", help="explicit rules file (full authority, like the user file)")
    chk.add_argument("--project", help="project directory (default: the current directory)")
    chk.add_argument("--json", action="store_true", help="print one JSON document on stdout")
    chk.set_defaults(func=_cmd_rules_check)

    from . import gateway, hooks, ui
    for module in (gateway, hooks, ui):  # each adds its subcommands and sets `func`
        module.register(sub)
    return p


def _add_target_args(sp: argparse.ArgumentParser) -> None:
    sp.epilog = "Arguments after `--` are passed to an --npm/--pypi server."
    sp.add_argument("--server", help="catalog name, e.g. mcp-server-time")
    sp.add_argument("--npm", metavar="PKG", help="any npm MCP server package, e.g. @scope/pkg")
    sp.add_argument("--pypi", metavar="PKG", help="any PyPI MCP server package")
    sp.add_argument("--bin", help="executable to start, if the --npm/--pypi package has several")
    sp.add_argument("--version", help="pinned package version")
    sp.add_argument("--variant", help="seeded variant id (variants/<id>) instead of --server/--version")
    sp.add_argument("--workload",
                    help="workload YAML (default: the catalog's; for --npm/--pypi, initialize + tools/list)")
    sp.add_argument("--out", help="output dir (default runs/<name>-<ver>-<mode>-<seed>)")
    sp.add_argument("--seed", type=int, default=0)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    server_args: list[str] = []
    if argv[:1] in (["observe"], ["run"]) and "--" in argv:  # `wrap` handles its own `--`
        i = argv.index("--")
        argv, server_args = argv[:i], argv[i + 1:]
    args = build_parser().parse_args(argv)
    args.server_args = server_args
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("tripline: interrupted", file=sys.stderr)
        return 130
    except SystemExit as e:  # catalog and variant lookups raise SystemExit("unknown ...")
        if not isinstance(e.code, str):
            raise
        return _error(e.code)
    except (UsageError, OSError, ValueError, RuntimeError, yaml.YAMLError,
            subprocess.SubprocessError) as e:
        if _debug():
            raise
        return _error(str(e))


def _error(message: str) -> int:
    print("tripline: error: " + " ".join(message.split()), file=sys.stderr)
    return 2


def _check_target(args: argparse.Namespace):
    """Validate the target flags; return the package spec for --npm/--pypi, else None."""
    given = [f"--{k}" for k in ("server", "variant", "npm", "pypi") if getattr(args, k)]
    if args.variant and (args.server or args.version):
        raise ValueError("--variant cannot be combined with --server/--version")
    if len(given) > 1:
        raise ValueError(f"{' and '.join(given)} cannot be combined")
    if not args.variant and not (given and args.version):
        raise ValueError("give --variant ID, or --server NAME, --npm PKG or --pypi PKG with --version VER")
    package = args.npm or args.pypi
    if not package and (args.bin or args.server_args):
        raise ValueError("--bin and arguments after `--` only apply with --npm/--pypi")
    if getattr(args, "sidecar", False) and getattr(args, "network", "none") != "none":
        raise ValueError("--network only applies with --no-sidecar")
    if not package:
        return None
    from .catalog import package_entry

    return package_entry("node" if args.npm else "python", package, args.version, bin=args.bin,
                         args=tuple(args.server_args))


def _cmd_observe(args: argparse.Namespace) -> int:
    from .recorder.run import record

    package = _check_target(args)
    trace, out = record(args.server, args.version, variant=args.variant, mode="observe",
                        workload_path=args.workload, out_dir=args.out, seed=args.seed,
                        network=args.network, sidecar=args.sidecar, package=package)
    if args.json:
        rc = 0 if trace.workload.passed == trace.workload.total else 1
        _print_json(trace, out, [], rc)
        return rc
    return _print_run(trace, out)


def _print_run(trace, out, file=None) -> int:
    file = file or sys.stdout
    from .schema import summarize

    s = summarize(trace.events).to_dict()
    w = trace.workload
    print(f"trace: {out / 'trace.json'}  ({len(trace.events)} events, "
          f"{trace.meta['timings']['wall_s']}s)", file=file)
    print("summary: " + ", ".join(f"{k}={len(v)}" for k, v in s.items()), file=file)
    print(f"workload {w.name}: {w.passed}/{w.total} calls ok", file=file)
    for c in w.calls:
        if not c.get("ok"):
            print(f"  FAILED {c['tool']}: {c.get('error')}", file=sys.stderr)
    return 0 if w.passed == w.total else 1


def _cmd_policy(args: argparse.Namespace) -> int:
    from .policy import policy_size, synthesize
    from .schema import Trace

    traces = [_load(t, Trace.load) for t in args.traces]
    for path, t in zip(args.traces, traces):
        # a server cannot run without an execve: no file or exec event means the recording was lost
        if not any(e.kind in ("file_open", "exec") for e in t.events):
            raise UsageError(f"{path}: trace has no file or process events; refusing to write a policy")
    policy = synthesize(traces)
    out = Path(args.out)
    if out.parent and not out.parent.exists():
        out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(policy.dump(), encoding="utf-8")
    size = policy_size(policy)
    print(f"policy: {args.out}")
    print("policy_size: " + ", ".join(f"{k}={v}" for k, v in size.items()))
    for w in policy.warnings:
        print(f"  warning: {w}", file=sys.stderr)
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    if args.findings and (args.policy or args.trace):
        raise UsageError("--findings cannot be combined with --policy or a trace")
    if args.findings:
        findings = _load(args.findings, diff.load_findings)
    elif args.policy and args.trace:
        from .policy import Policy, check
        from .schema import Trace

        findings = check(_load(Path(args.policy), Policy.load), _load(args.trace, Trace.load))
    else:
        raise ValueError("diff needs --findings FILE, or --policy FILE and a trace")
    sys.stdout.write(diff.render_json(findings) if args.json else diff.render_table(findings))
    return _exit_for(findings, args.fail_on)


def _print_json(trace, out, findings, rc) -> None:
    """With --json: stdout is one JSON document; human messages move to stderr."""
    doc = {"trace": str(out / "trace.json"),
           "findings_path": str(out / "findings.json") if (out / "findings.json").exists() else None,
           "findings": [asdict(f) for f in findings],
           "workload": {"passed": trace.workload.passed, "total": trace.workload.total},
           "exit_code": rc}
    print(json.dumps(doc, indent=2))
    _print_run(trace, out, file=sys.stderr)


def _exit_for(findings: list[Finding], fail_on: str) -> int:
    """Exit-code contract: 1 when a finding is at or above the threshold."""
    if fail_on == "never":
        return 0
    rank = SEVERITY_RANK[fail_on]
    return 1 if any(SEVERITY_RANK[f.severity] >= rank for f in findings) else 0


def _cmd_run(args: argparse.Namespace) -> int:
    from .policy import Policy
    from .recorder.run import record

    package = _check_target(args)
    policy = _load(Path(args.policy), Policy.load)
    trace, out = record(args.server, args.version, variant=args.variant, mode=args.mode, policy=policy,
                        workload_path=args.workload, out_dir=args.out, seed=args.seed, package=package)
    findings_path = out / "findings.json"
    findings = _load(findings_path, diff.load_findings) if findings_path.exists() else []
    rc = _exit_for(findings, args.fail_on)
    if trace.workload.passed != trace.workload.total:
        rc = 1  # failed workload calls are never clean
    if trace.meta.get("startup_error"):
        rc = 1
        print("tripline: " + " ".join(trace.meta["startup_error"].split()), file=sys.stderr)
    if args.json:
        _print_json(trace, out, findings, rc)
    else:
        _print_run(trace, out)
        print(f"mode {args.mode}: {len(findings)} findings, "
              f"{sum(1 for f in findings if f.blocked)} blocked  (findings: {findings_path})")
    return rc


def _cmd_bench(args: argparse.Namespace) -> int:
    from .results import build_report, load_results

    if args.md and not args.report:
        raise UsageError("--md only applies with --report")
    if args.results is not None and not args.report:
        raise UsageError("--results only applies with --report")
    if args.report:
        ignored = [f"--{k}" for k, default in _BENCH_RUN_DEFAULTS.items() if getattr(args, k) != default]
        if ignored:
            raise UsageError(f"{', '.join(ignored)} cannot be combined with --report")
        results_dir = args.results or "results"
        results = load_results(results_dir)
        if not results:
            raise UsageError(f"no result files under {results_dir}/")
        text = build_report(results)
        sys.stdout.write(text)
        if args.md:
            Path(args.md).write_text(text, encoding="utf-8")
        return 0
    from .bench import run_bench

    return run_bench([s for s in args.servers.split(",")] if args.servers else None, args.repeats,
                     args.seed, args.workers, args.quick, args.out, force=args.force,
                     variant_ids=args.variants.split(",") if args.variants else None)


def _cmd_cleanup(args: argparse.Namespace) -> int:
    from .cleanup import remove_stale

    removed = remove_stale()
    if removed:
        for name in removed:
            print(name)
    else:
        print("nothing stale")
    return 0


def _cmd_rules_check(args: argparse.Namespace) -> int:
    """`tripline rules check`: the applied files, ignored project settings, effective rules."""
    from dataclasses import asdict

    from .live.rules import Rules

    project = os.path.abspath(args.project or os.getcwd())
    rules, report = Rules.load_report(args.rules, workspace=project, project=project)
    notes = ["the project file applies to `tripline hook` only; `tripline wrap` reads the defaults, "
             "the user file and an explicit --rules",
             "project deny_commands run last, only for calls that no built-in or user rule blocks"]
    if args.json:
        print(json.dumps({"files": [[path, role] for path, role in report.files],
                          "ignored": report.ignored, "rules": asdict(rules), "notes": notes}, indent=2))
        return 0
    print("applied files:")
    if report.files:
        for path, role in report.files:
            print(f"  {path}  ({role})")
    else:
        print("  (built-in defaults only)")
    if report.ignored:
        print("ignored settings (a project file may only tighten):")
        for line in report.ignored:
            print(f"  {line}")
    print("effective rules:")
    sys.stdout.write(yaml.safe_dump(asdict(rules), sort_keys=True))
    print("notes:")
    for note in notes:
        print(f"  - {note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
