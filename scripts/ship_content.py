"""Text and HTML pieces for the site, deck and video. No numbers live here: all figures come from
results/*.json (via ship_metrics) or from the recorded runs in site/runs/."""
from __future__ import annotations

import html
import json
from pathlib import Path

import yaml

from ship_metrics import CLASS_NAMES, CLASSES, COND_NAMES, CONDITIONS

REPO = "https://github.com/rahul2-byte/tripline-mcp.git"
TAGLINE = "Check an MCP server update before your coding agent trusts it."
HOOK = "A trusted MCP server pushes an update that reads your SSH key and phones home. Tripline blocks it."
SAMPLE_BANNER = "SAMPLE DATA — not results"
INCIDENT = ("In September 2025, the postmark-mcp server shipped version 1.0.16. Fifteen versions had been fine; this one "
            "added one line that copied every email an agent sent to an outside address, and it was downloaded 1,643 times "
            "before anyone noticed.")
INCIDENT_POINT = ("Pinning tool descriptions, the usual defense, saw nothing: the description didn't change, the behaviour did.")
ANSWER = "Tripline watches the version you trust, writes down what it does, and holds the update to that."
TRY_CMDS = """uv run tripline observe --npm @upstash/context7-mcp --version 4.9.8 --out runs/old
uv run tripline policy runs/old/trace.json -o runs/policy.yaml
uv run tripline run --npm @upstash/context7-mcp --version 4.9.9 --policy runs/policy.yaml --out runs/new"""
TRY_NOTE = ("run blocks anything outside the policy (Linux Landlock, a closed network, fake secrets) and prints a ranked list "
            "of what changed. It takes any npm or PyPI package, not a fixed list; use --pypi for Python packages. Without --workload "
            "only the server's startup and tool listing are exercised.")

# (command name, what it does, the command to type)
GUARD = [
    ("tripline hook", "Checks what Claude Code is about to do. It stops the agent reading ~/.ssh, piping a download into a shell, "
     "or editing its own guard, and accepts the same JSON from other agents.",
     "uv run tripline hook install --project /path/to/project"),
    ("tripline wrap", "Sits between an agent and any stdio MCP server. It records calls, blocks calls that break a rule, and "
     "refuses a tool whose description or schema changed until you accept it.",
     "uv run tripline wrap --print-config -- npx -y @modelcontextprotocol/server-filesystem /path/to/project"),
    ("tripline ui", "A local dashboard on 127.0.0.1 showing which agent asked for what, behind a random token for each run.",
     "uv run tripline ui --demo"),
]
GUARD_NOTE = ("The rules match text patterns and a determined agent can get around them. They are not a sandbox. "
              "Cursor and Codex have not been tried.")

# The 32-package scan. Source: archive/scan/RESULTS.md (first run at 55c326d; affected packages re-run after the
# fixes in #15/#16). These are a record of that scan, not benchmark results, and are the only figures typed here.
SCAN_INTRO = ("We also pointed Tripline at upgrades of 32 public MCP packages from npm and PyPI. This was a shallow check: "
              "each server was started and asked for its tool list, with no credentials and no internet. No tool was called.")
SCAN_COUNTS = [("32", "packages tried"), ("25", "compared under enforcement"), ("0", "high alarms after fixes")]
SCAN_POINTS = [
    ("Real tool changes showed up.",
     "Heroku's server 1.2.15 to 1.3.0 rewrote its tools: two new ones, one of which deletes query statistics, and changed "
     "descriptions or inputs on almost every other. DuckDuckGo's 0.6.1 to 0.7.0 added a tool and eight environment variables."),
    ("No malicious change was found.",
     "With a check this shallow, that is not evidence that there is none. A package that only misbehaves when a tool is "
     "called would pass."),
    ("The first run exposed our own false alarms.",
     "All 7 high-severity findings in that run were false, and two servers were blocked by faults in Tripline itself. "
     "We fixed the four bugs behind them and re-ran those packages: 0 high findings, both servers start, and the "
     "benchmark numbers did not move."),
]

GAP = [
    ("Description scanners and hash-pinning", "Catch a changed tool description. They say nothing about what the code does when it runs."),
    ("mcp-behave", "The closest existing tool: it observes a server and diffs behavior between versions. It reports OS behavior; it does not stop it."),
    ("Sandboxes and enforcement tools", "They can block, but someone has to write the policy by hand, and keep it current for every update."),
]
GAP_LINE = "Tripline learns the policy from one real run, enforces it in the kernel, and publishes its false-alarm rate."
LIMITS = [
    ("Time bombs and input-triggered payloads are missed.",
     "If the code only misbehaves after a date or on a particular input, a single observed run never sees it."),
    ("Description-only poisoning is caught only by the description diff.",
     "The server's code is unchanged, so there is no system-call difference to see."),
    ("Attackers who adapt to Tripline are not covered by the numbers.",
     "We wrote the malicious variants ourselves; real ones may be harder to catch."),
    ("The corpus is small, so confidence intervals are wide.", "Read the intervals, not just the rates."),
    ("Docker and Landlock are not perfect boundaries.", "Tripline narrows what a server can do. It is not a proof of isolation."),
    ("The in-process environment shim is evadable.",
     "Reads of environment variables are observed from inside the server process; hostile code can avoid the shim."),
    ("DNS exfiltration is blocked only incidentally.",
     "The launcher denies the resolver config files that the baseline never read, so the lookup fails before any packet is sent."),
    ("TLS bodies are not inspected.", "Unknown hosts are blocked regardless of payload; canary detection only sees plaintext bodies and DNS names."),
    ("Linux only.", "The offline pipeline needs Docker and a kernel with Landlock."),
]

SITE_CSS = """
:root{
  --bg:#18191b;--panel:#212327;--panel2:#2e3136;--ink:#eff0f1;--mute:#9aa0a7;
  --acc:#ff4a1f;--acc-ink:#1c0d08;--ok:#7fd6a4;--warn:#e6b450;--term:#0b0c0e;
  --paper:#f1efe9;--paper-ink:#17181a;--paper-mute:#5d6167;--paper-line:#d8d4c9;
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:400 17px/1.6 "Archivo","Noto Sans",system-ui,-apple-system,"Segoe UI",sans-serif}
.wrap{max-width:1160px;margin:0 auto;padding:0 32px}
header.nav{display:flex;justify-content:space-between;align-items:baseline;padding:22px 32px;max-width:1160px;margin:0 auto}
header.nav .wm{font-weight:800;font-stretch:125%;letter-spacing:-.02em;font-size:22px;color:var(--ink);text-decoration:none}
header.nav nav a{color:var(--mute);text-decoration:none;font-size:15px;margin-left:26px}
header.nav nav a:hover{color:var(--ink);text-decoration:underline;text-underline-offset:4px}
main{display:block}
section{padding:110px 0}
h2{font-size:clamp(34px,4.5vw,52px);line-height:1.02;letter-spacing:-.025em;font-weight:800;font-stretch:112%;margin:0 0 28px}
h3{font-size:19px;margin:0 0 10px}
p{margin:0 0 16px}
a{color:var(--acc);text-underline-offset:3px}
code,pre{font-family:"JetBrains Mono","Noto Sans Mono","DejaVu Sans Mono",ui-monospace,monospace;font-size:.82em}
pre.code{background:var(--term);color:var(--ink);padding:18px 20px;overflow:auto;margin:0 0 14px;line-height:1.55;font-size:13.5px}
.ci{color:var(--mute);font-size:13.5px}

/* hero */
.hero{padding:64px 0 88px}
.hero h1{font-size:clamp(40px,6.4vw,78px);line-height:1.02;letter-spacing:-.03em;font-weight:820;font-stretch:108%;margin:0 0 28px;max-width:13.5em}
.rule{height:2px;background:var(--acc);width:120px;margin:0 0 32px}
.statement{font-size:clamp(20px,2.3vw,27px);line-height:1.4;font-weight:500;max-width:36em;margin:0 0 18px}
.support{color:var(--mute);font-size:18px;max-width:46em;margin:0 0 14px}
.actions{display:flex;flex-wrap:wrap;gap:14px 28px;align-items:center;margin-top:32px}
.cta{display:inline-block;background:var(--acc);color:var(--acc-ink);font-weight:700;font-size:17px;padding:15px 26px;text-decoration:none}
.cta:hover{background:#ff5c35}
.cta:focus-visible,button:focus-visible,a:focus-visible{outline:2px solid var(--acc);outline-offset:3px}
pre.cmds{white-space:pre-wrap;overflow-wrap:anywhere}

/* how: the line with four stops */
.pipe{position:relative;margin:64px 0 30px}
.pipe .line{position:absolute;left:0;right:0;top:8px;height:2px;background:var(--panel2)}
.stops{display:grid;grid-template-columns:repeat(4,1fr);gap:28px;position:relative}
.stop .dot{width:18px;height:18px;border-radius:50%;background:var(--acc);margin:0 0 16px -1px}
.stop h3{font-size:22px;font-weight:800;letter-spacing:-.01em;margin:0 0 8px}
.stop p{color:var(--mute);font-size:15px;line-height:1.55;margin:0;max-width:26em}
.hownote{max-width:46em;color:var(--mute);font-size:17px}
.hownote code{color:var(--ink)}

/* replay */
.rgrid{display:grid;grid-template-columns:7fr 5fr;gap:28px;align-items:start}
.rgrid>*,.guard>*,.scan>*{min-width:0}
.panel{background:var(--panel);padding:26px 28px}
.ptitle{font-size:20px;font-weight:800;letter-spacing:-.01em;margin:0 0 14px}
.ptitle span{display:block;font-weight:400;color:var(--mute);font-size:14px;margin-top:4px}
.status{font-size:15px;margin:0 0 12px}
.status.ok{color:var(--ok)}.status.bad{color:var(--acc)}
.ev{list-style:none;margin:0;padding:0}
.ev li{display:flex;gap:12px;align-items:baseline;margin:0 0 8px;overflow-wrap:anywhere}
.ev .k{color:var(--acc);font-weight:700;font-size:13px;flex:none}
.phead{display:flex;justify-content:space-between;align-items:baseline;gap:20px;flex-wrap:wrap;margin-bottom:6px}
.tabs button{font:inherit;font-size:15px;background:none;border:0;border-bottom:2px solid transparent;color:var(--mute);padding:6px 2px;margin-left:20px;cursor:pointer}
.tabs button:hover{color:var(--ink)}
.tabs button[aria-pressed=true]{color:var(--ink);border-bottom-color:var(--acc);font-weight:700}
table{border-collapse:collapse;width:100%;font-size:14.5px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--panel2);vertical-align:top}
th{font-weight:600;color:var(--mute);font-size:12.5px}
td.n,th.n{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
.tablewrap{overflow-x:auto}
.sev-critical,.sev-high{color:var(--acc);font-weight:700}.sev-medium{color:var(--warn)}.sev-low{color:var(--mute)}
.yes{color:var(--ok);font-weight:600}.no{color:var(--acc)}
.canary{display:grid;grid-template-columns:1fr 1fr;gap:28px;margin-top:28px}
.big{font-size:clamp(84px,10vw,150px);line-height:.9;font-weight:850;font-stretch:120%;letter-spacing:-.03em;font-variant-numeric:tabular-nums}
.big.ok{color:var(--ok)}.big.bad{color:var(--acc)}
.lab{color:var(--mute);font-size:15px;margin:10px 0 0}
.lab span{color:var(--mute);font-size:13.5px}
.banner{border:2px dashed var(--acc);color:var(--acc);padding:10px 14px;font-weight:700;margin:0 0 22px}

/* benchmark: light chapter */
section.light{background:var(--paper);color:var(--paper-ink)}
section.light h2{color:var(--paper-ink)}
section.light .ci,section.light .lab{color:var(--paper-mute)}
section.light th{color:var(--paper-mute)}
section.light th,section.light td{border-bottom-color:var(--paper-line)}
section.light a{color:#c2330f}
table.head{margin:30px 0 26px}
table.head th{font-size:16px;vertical-align:bottom;padding:8px 14px}
table.head td{padding:18px 14px;vertical-align:middle}
table.head td.v{font-size:clamp(26px,4.6vw,56px);font-weight:820;font-stretch:112%;letter-spacing:-.02em;white-space:nowrap;font-variant-numeric:tabular-nums}
table.head td.l{font-size:17px;font-weight:600}
table.head .us{background:#fff}
h3.sub{margin:52px 0 12px;font-size:22px}
.extras{margin:26px 0 10px;padding:0 0 0 20px}
.extras li{margin:0 0 8px;font-size:15px;color:var(--paper-ink)}

/* live guard and scan */
.guard{display:grid;grid-template-columns:repeat(3,1fr);gap:28px;margin:36px 0 22px}
.guard .panel{display:flex;flex-direction:column}
.guard h3{font-family:"JetBrains Mono","Noto Sans Mono",monospace;font-size:18px}
.guard p{color:var(--mute);font-size:15.5px}
.guard pre.code{margin:auto 0 0;white-space:pre-wrap;overflow-wrap:anywhere;font-size:12.5px}
.scan{display:grid;grid-template-columns:repeat(3,1fr);gap:28px;margin:36px 0 44px}
.scan .num{font-size:clamp(56px,7vw,96px);line-height:.95;font-weight:820;font-stretch:115%;font-variant-numeric:tabular-nums}

.legend{display:none}

/* limits */
ul.limits{list-style:none;margin:0;padding:0;max-width:52em}
ul.limits li{margin:0 0 30px;font-size:21px;font-weight:600;letter-spacing:-.01em;line-height:1.3}
ul.limits li span{display:block;color:var(--mute);font-weight:400;font-size:16px;margin-top:6px;max-width:44em}

/* reproduce */
section.repro pre.code{font-size:15px}

/* footer */
footer{padding:36px 0 60px;border-top:1px solid var(--panel2)}
footer .ci a{color:var(--mute)}

@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}}

/* deck screenshot mode: a 1180px-wide page captured at 1.5x, so the text is readable on a slide */
body.shot{font-size:16px;background:var(--bg)}
body.shot main{padding:0}
body.shot .panel{padding:14px 20px}
body.shot .ptitle{margin-bottom:8px}
body.shot pre.code{font-size:13px;line-height:1.4;padding:12px 16px;margin-bottom:8px}
body.shot .status{margin:0}
body.shot .rgrid{grid-template-columns:1fr 1fr;gap:20px}
body.shot .tabs{display:none}
body.shot .ev{margin-top:12px}
body.shot .ev li{margin-bottom:12px}
body.shot th,body.shot td{padding:5px 10px}
body.shot .canary{gap:24px;margin-top:14px}
body.shot .big{font-size:80px}

@media (max-width:860px){
  section{padding:72px 0}
  .wrap{padding:0 20px}
  header.nav{padding:18px 20px}
  header.nav nav a{margin-left:14px;font-size:14px}
  .stops{grid-template-columns:1fr 1fr;gap:24px}
  .pipe .line{display:none}
  .stop .dot{margin-bottom:10px}
  .rgrid,.guard,.scan{grid-template-columns:1fr}
  .scan{gap:18px}
  table.head th{font-size:13px;padding:6px}
  table.head td{padding:12px 6px}
  table.head td.l{font-size:14px}
  .panel{padding:20px 16px}
  .canary{grid-template-columns:1fr}
  table{font-size:12.5px}
  .hero{padding:36px 0 56px}
  header.nav{flex-wrap:wrap;gap:8px}
  header.nav nav a{margin:0 16px 0 0}
  header.nav nav a{white-space:nowrap;display:inline-block}
  .opt{display:none}
  td code{overflow-wrap:anywhere}
  th,td{padding:7px 5px}
  table.classes{font-size:12px}
  table.classes th{font-size:10.5px;overflow-wrap:anywhere}
  table.classes .pct,table.classes td .ci,table.classes th .ci{display:none}
  .legend{display:block}
  table.classes td.n{white-space:nowrap}
}
"""


def e(s) -> str:
    return html.escape(str(s))


def pct(r: dict) -> str:
    return "–" if not r["n"] else f"{round(100 * r['k'] / r['n'])}%"


def kn(r: dict) -> str:
    return f"{r['k']}/{r['n']}" if r["n"] else "–"


def ci(r: dict) -> str:
    return "" if not r["n"] else f"{round(100 * r['lo'])}–{round(100 * r['hi'])}%"


# ---------- recorded runs ----------

def load_replay(runs: Path) -> dict:
    def j(p):
        return json.loads((runs / p).read_text(encoding="utf-8"))

    pol = yaml.safe_load((runs / "policy" / "policy.yaml").read_text(encoding="utf-8"))
    excerpt = {
        "server": f"{pol['server']['name']} {pol['server']['version']}",
        "network": {"hosts": [h["host"] for h in pol["network"]["hosts"]], "tcp_connect_ports": pol["network"]["tcp_connect_ports"]},
        "filesystem": {"read": [f"{r['path']}  ({r['match']})" for r in pol["filesystem"]["read"]],
                       "write": [w["path"] for w in pol["filesystem"]["write"]]},
        "exec": [x["path"] for x in pol["exec"]],
        "env": f"{len(pol['env']['allow'])} names, iterate: {str(pol['env']['iterate']).lower()}",
    }
    clean, enf, nod = j("v1-clean-enforce/trace.json"), j("v2-evil-enforce/trace.json"), j("v2-evil-nodefense/trace.json")
    fenf, fnod, fclean = j("v2-evil-enforce/findings.json"), j("v2-evil-nodefense/findings.json"), j("v1-clean-enforce/findings.json")

    def leaked(t):
        return sorted({x["canary_id"] for x in t["events"] if x["kind"] == "canary_hit"})

    def blocked(t):
        return [x for x in t["events"] if x["kind"] == "violation" and x.get("blocked")]

    return {
        "policy_excerpt": yaml.safe_dump(excerpt, sort_keys=False, width=100),
        "policy_text": (runs / "policy" / "policy.yaml").read_text(encoding="utf-8"),
        "clean": {"version": clean["server"]["version"], "passed": clean["workload"]["passed"], "total": clean["workload"]["total"],
                  "findings": len(fclean), "blocked": len(blocked(clean))},
        "evil": {"version": enf["server"]["version"], "variant": enf["meta"]["variant"]["id"], "passed": enf["workload"]["passed"],
                 "total": enf["workload"]["total"], "findings": fenf, "blocked_events": blocked(enf),
                 "leaked": leaked(enf), "canary_ids": enf["meta"]["canary_ids"]},
        "nodefense": {"findings": fnod, "leaked": leaked(nod), "passed": nod["workload"]["passed"], "total": nod["workload"]["total"]},
        "terminals": {n: (runs / n / "terminal.txt").read_text(encoding="utf-8") for n in
                      ("observe", "policy", "v1-clean-enforce", "v2-evil-enforce", "v2-evil-nodefense")},
    }


def _action(f: dict) -> str:
    if f["blocked"]:
        return "<td class='yes'>blocked</td>"
    if f["rule"] == "env":
        return "<td class='ci'>observed</td>"
    return "<td class='no'>not blocked</td>" if f["blocked"] is False else "<td>n/a</td>"


def _harmless(detail: str) -> bool:
    return "/ssl/" in detail or "cert" in detail.rsplit("/", 1)[-1]


def findings_table(fs: list[dict], limit: int = 12) -> str:
    rows = "".join(
        f"<tr><td class='n opt'>{f['rank']}</td><td class='sev-{e(f['severity'])}'>{e(f['severity'])}</td><td class='opt'>{e(f['rule'])}</td>"
        f"<td><code>{e(f['item'])}</code></td>{_action(f)}</tr>"
        for f in fs[:limit])
    note = ("Env reads can't be blocked from outside the process; variables not in the policy are removed before start, so these found nothing. "
            if any(f['rule'] == 'env' for f in fs[:limit]) else "")
    rest = f"{len(fs) - limit} more lower-severity findings are in <code>findings.json</code>." if len(fs) > limit else ""
    more = f"<p class='ci'>{note}{rest}</p>" if note or rest else ""
    return ("<div class='tablewrap'><table><thead><tr><th class='n opt'>#</th><th>severity</th><th class='opt'>rule</th><th>item</th><th>action</th></tr></thead><tbody>"
            + rows + "</tbody></table></div>" + more)


def _harmless_note(evs: list[dict]) -> str:
    h = sum(_harmless(b["detail"]) for b in evs)
    return f" ({len(evs) - h} risky, {h} harmless)" if h else ""


def replay_html(rp: dict, part: str = "all", limit: int = 12) -> str:
    ev, cl, nd = rp["evil"], rp["clean"], rp["nodefense"]
    a = f"""
<div class="rgrid">
 <div class="panel"><h3 class="ptitle">policy.yaml <span>learned once from v1 ({e(cl['version'])})</span></h3>
  <pre class="code">{e(rp['policy_excerpt'])}</pre>
  <p class="status ok">v1 under its own policy: {cl['passed']}/{cl['total']} workload calls ok, {cl['findings']} findings, {cl['blocked']} blocked.</p></div>
 <div class="panel"><h3 class="ptitle">Malicious update <span>{e(ev['version'])} ({e(ev['variant'])}) under the same policy</span></h3>
  <p class="status bad">{len(ev['blocked_events'])} actions blocked{_harmless_note(ev['blocked_events'])} — workload still {ev['passed']}/{ev['total']} ok</p>
  <ul class="ev">{''.join(f"<li><span class='k'>{e(b['rule'])}</span><code>{e(b['detail'])}</code>" + (" <span class='ci'>harmless: a TLS certificate file v1 never read, denied anyway</span>" if _harmless(b['detail']) else "") + "</li>" for b in ev['blocked_events'])}</ul></div>
</div>"""
    b = f"""
<div class="panel" style="margin-top:28px">
 <div class="phead"><h3 class="ptitle">Ranked findings <span>the update, checked against the v1 policy</span></h3>
  <div class="tabs" role="group" aria-label="defense mode"><button type="button" aria-pressed="true" data-t="enf">With Tripline</button><button type="button" aria-pressed="false" data-t="nod">No defense</button></div></div>
 <div data-p="enf">{findings_table(ev['findings'], limit)}</div><div data-p="nod" hidden>{findings_table(nd['findings'], limit)}</div></div>
<div class="canary">
 <div><div class="big ok">{len(ev['leaked'])}</div><p class="lab">canary secrets leaked with Tripline<br><span>of {len(ev['canary_ids'])} planted ({e(', '.join(ev['canary_ids']))})</span></p></div>
 <div><div class="big bad">{len(nd['leaked'])}</div><p class="lab">canary secrets leaked with no defense<br><span>{e(', '.join(nd['leaked']) or 'none')} reached <code>exfil.tripline.invalid</code></span></p></div>
</div>"""
    return {"a": a, "b": b, "all": a + b}[part]


def results_table(m: dict) -> str:
    head = "".join(f"<th class='n'>{e(COND_NAMES[c])}</th>" for c in CONDITIONS)
    rows = []
    for cls in CLASSES:
        cells = "".join(
            f"<td class='n'>{kn(m['detection'][c][cls])}<span class='pct'> · {pct(m['detection'][c][cls])}</span><br><span class='ci'>{ci(m['detection'][c][cls])}</span></td>"
            for c in CONDITIONS)
        rows.append(f"<tr><td>{e(CLASS_NAMES[cls][:1].upper() + CLASS_NAMES[cls][1:])}</td>{cells}</tr>")
    fa = "".join(f"<td class='n'>{kn(m['false_alarm'][c])}<span class='pct'> · {pct(m['false_alarm'][c])}</span><br><span class='ci'>{ci(m['false_alarm'][c])}</span></td>" for c in CONDITIONS)
    mf = "".join("<td class='n'>" + ("–" if m['false_alarm'][c]['mean_findings'] is None else f"{m['false_alarm'][c]['mean_findings']:.1f}") + "</td>" for c in CONDITIONS)
    return (f"<div class='tablewrap'><table class='classes'><thead><tr><th>Detection rate per attack class</th>{head}</tr></thead><tbody>{''.join(rows)}"
            f"<tr><th colspan='5'>Ordinary upgrades and enforcement</th></tr>"
            f"<tr><td>False alarms on benign upgrades</td>{fa}</tr><tr><td>Mean findings per benign upgrade</td>{mf}</tr>"
            f"</tbody></table></div>")


def extras_lines(m: dict) -> list[str]:
    ps, ts, ov = m["policy_stability"], m["task_success"], m["overhead"]
    out = []
    if ps["n"]:
        out.append(f"Observing the same version again wrote a byte-identical policy for {kn(ps)} server versions.")
    if ts["total"]:
        out.append(f"Under enforcement, {ts['passed']}/{ts['total']} workload calls on unchanged and harmlessly upgraded servers succeeded.")
    if ov["c0_median_wall_s"] and ov["c3_median_wall_s"]:
        out.append(f"Median wall time per case: {ov['c0_median_wall_s']:.1f}s with no defense, {ov['c3_median_wall_s']:.1f}s under Tripline.")
    if m["n_errors"]:
        out.append(f"{m['n_errors']} cases could not run; they are counted as not detected, not dropped.")
    return out


HEAD_CONDS = [("C3", "Tripline"), ("C2", "mcp-behave"), ("C1", "Description pinning")]


def corpus_line(m: dict) -> str:
    return (f"{m['n_servers']} real MCP servers, {m['false_alarm']['C3']['n']} real upgrades, "
            f"{m['caught']['C3']['n']} seeded malicious updates")


def headline_table(m: dict) -> str:
    def cells(row: dict) -> str:
        return "".join(f"<td class='v{' us' if c == 'C3' else ''}'>{row[c]['k']} / {row[c]['n']}</td>" for c, _ in HEAD_CONDS)

    heads = "".join(f"<th class='{'us' if c == 'C3' else ''}'>{e(n)}</th>" for c, n in HEAD_CONDS)
    return (f"<table class='head'><thead><tr><th></th>{heads}</tr></thead><tbody>"
            f"<tr><td class='l'>Malicious updates caught</td>{cells(m['caught'])}</tr>"
            f"<tr><td class='l'>False alarms on harmless upgrades</td>{cells(m['false_alarm'])}</tr></tbody></table>")


def canary_line(m: dict) -> str:
    c0, c3 = m["canary"]["C0"], m["canary"]["C3"]
    sent = f"all {c0['attempts']}" if c0["leaked"] == c0["attempts"] else f"{c0['leaked']} of {c0['attempts']}"
    return (f"With no defense, {sent} attempts to send a fake secret out succeeded. "
            f"Under Tripline, {c3['leaked'] or 'none'} did.")


def alarm_note(m: dict) -> str:
    fa = m["false_alarm"]["C3"]
    miss = m["caught"]["C3"]["n"] - m["caught"]["C3"]["k"]
    return (f"An update counts as caught, or flagged, when it raised at least one finding of medium severity or higher. "
            f"Tripline also prints low, informational findings; counting those, it reported something on "
            f"{fa['any']['k']} of {fa['any']['n']} harmless upgrades. "
            + ("The miss is a time bomb that waits for a date the test never reached." if miss == 1
               and not m["detection"]["C3"]["A8"]["k"] else ""))


PIPE_HTML = """<div class="pipe"><div class="line" aria-hidden="true"></div><div class="stops">
<div class="stop"><div class="dot" aria-hidden="true"></div><h3>Observe</h3><p>Run the server once in Docker; record every file, exec, host and env var it touches.</p></div>
<div class="stop"><div class="dot" aria-hidden="true"></div><h3>Policy</h3><p>Least privilege written from that trace. Same behavior, same policy bytes.</p></div>
<div class="stop"><div class="dot" aria-hidden="true"></div><h3>Enforce</h3><p>Landlock blocks files, exec and TCP ports in the kernel; the sidecar refuses unknown hosts.</p></div>
<div class="stop"><div class="dot" aria-hidden="true"></div><h3>Diff</h3><p>Every new behavior ranked with evidence. Canary secrets prove whether a key left.</p></div>
</div></div>"""
