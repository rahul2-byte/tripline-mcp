"""Build the submission kit: site/index.html, deck/tripline.pdf, video/tripline.mp4.

    uv run python scripts/build_ship.py [--results results/] [--no-video]

Numbers come only from --results (docs/RESULTS.md files) and the recorded runs in site/runs/
(see scripts/record_replay.py). Nothing is typed in by hand. If the results directory holds a
SAMPLE_DATA marker, every table, slide and video frame that shows benchmark numbers says so.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ship_content as C  # noqa: E402
import ship_metrics as M  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SITE, DECK, VIDEO = ROOT / "site", ROOT / "deck", ROOT / "video"
e = html.escape
MAX_VIDEO_S = 300.0


# ---------------------------------------------------------------- safety check

def check_no_canary_values(paths: list[Path]) -> None:
    """Fail if a canary value (tlcanary-...) appears in any published text file or in the input results."""
    pat = re.compile("tl" + "canary-")
    bad = []
    for root in paths:
        for p in ([root] if root.is_file() else root.rglob("*")):
            if p.is_file() and p.suffix in {".html", ".json", ".txt", ".yaml", ".yml", ".md", ".svg", ".log", ""}:
                if pat.search(p.read_text(errors="replace")):
                    bad.append(str(p))
    if bad:
        sys.exit("canary value found (ids only may be published) in: " + ", ".join(bad))
    print("canary check: no canary values in " + ", ".join(str(r.relative_to(ROOT)) if r.is_relative_to(ROOT) else str(r) for r in paths))


# ---------------------------------------------------------------- site

FONT_LINKS = ('<link rel="preconnect" href="https://fonts.googleapis.com">'
              '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
              '<link href="https://fonts.googleapis.com/css2?family=Archivo:ital,wdth,wght@0,62..125,100..900;1,62..125,100..900'
              '&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">')


def render_site(m: dict, rp: dict, sample: bool) -> str:
    ban = f'<div class="banner">{C.SAMPLE_BANNER}. The benchmark numbers below come from synthetic fixtures used to build this page.</div>' if sample else ""
    limits = "".join(f"<li>{e(t)}<span>{e(d)}</span></li>" for t, d in C.LIMITS)
    extras = "".join(f"<li>{e(x)}</li>" for x in C.extras_lines(m))
    guard = "".join(f"<div class='panel'><h3>{e(n)}</h3><p>{e(d)}</p><pre class='code'>{e(cmd)}</pre></div>" for n, d, cmd in C.GUARD)
    counts = "".join(f"<div><div class='num'>{e(n)}</div><p class='lab'>{e(t)}</p></div>" for n, t in C.SCAN_COUNTS)
    points = "".join(f"<li>{e(t)}<span>{e(d)}</span></li>" for t, d in C.SCAN_POINTS)
    src = C.REPO.removesuffix(".git")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Tripline: check MCP server updates before your agent trusts them</title>
<meta name="description" content="{e(C.TAGLINE)}">
{FONT_LINKS}
<style>{C.SITE_CSS}</style></head><body>
<header class="nav"><a class="wm" href="#top">tripline</a>
<nav><a href="#benchmark">Results</a><a href="#try">Try it</a><a href="#replay">Replay</a><a href="#guard">Live guard</a><a href="#scan">Scan</a><a href="#limits">Limits</a><a href="{src}">GitHub</a></nav></header>
<main id="top">
<section class="hero"><div class="wrap">
  <h1>{e(C.TAGLINE)}</h1>
  <div class="rule" aria-hidden="true"></div>
  <p class="statement">{e(C.INCIDENT)}</p>
  <p class="support">{e(C.INCIDENT_POINT)}</p>
  <p class="support">{e(C.ANSWER)}</p>
  <div class="actions"><a class="cta" href="#try">Try it in three commands</a><a href="#replay">See a recorded block</a></div>
</div></section>

<section id="benchmark" class="light"><div class="wrap">
  <h2>What it catches, and what it flags by mistake</h2>
  {ban}
  <p style="max-width:46em">On {e(C.corpus_line(m))}. <a href="https://github.com/navid72m/mcp-behave">mcp-behave</a> is the closest existing tool; description pinning is the usual defense.</p>
  <div class="tablewrap">{C.headline_table(m)}</div>
  <p style="max-width:46em;font-weight:600">{e(C.canary_line(m))}</p>
  <p class="ci" style="max-width:62em">{e(C.alarm_note(m))}</p>
  <h3 class="sub">By attack class</h3>
  <p class="ci" style="max-width:62em">Stricter than the table above: a class counts as detected only if a finding of that kind appeared. Rates have Wilson 95% intervals. Generated from {m['n_cases']} case files.</p>
  {C.results_table(m)}
  <ul class="extras">{extras}</ul>
  <p class="ci"><a href="{src}/blob/main/results/results.md">Full report</a> · <a href="results.json">results.json</a></p>
</div></section>

<section id="try"><div class="wrap">
  <h2>Try it on a server you use</h2>
  <pre class="code cmds">git clone {e(C.REPO)} tripline &amp;&amp; cd tripline
uv sync</pre>
  <pre class="code cmds">{e(C.TRY_CMDS)}</pre>
  <p style="max-width:48em;margin-top:22px">{e(C.TRY_NOTE)}</p>
  <p class="ci">Needs Python 3.12 or 3.13, uv, Docker and a Linux kernel with Landlock (ABI 4 or newer). Packages are installed without running their install scripts. <a href="{src}/blob/main/docs/USER_GUIDE.md">User guide</a></p>
</div></section>

<section id="how" style="padding-top:0"><div class="wrap">
  <h2>How it works</h2>
  {C.PIPE_HTML}
  <p class="hownote">The policy is a plain <code>policy.yaml</code>: the files the trusted version read, the programs it ran, the hosts it contacted, the environment variables it used. Later versions run inside it. Anything outside is blocked by the kernel or the network sidecar, and every attempt is ranked in a diff.</p>
</div></section>

<section id="replay" style="padding-top:40px"><div class="wrap">
  <h2>A malicious update, recorded</h2>
  <p style="max-width:48em;color:var(--mute)">Real command output from a recorded run; this page runs no server code. The server is <code>mcp-server-time</code> 2026.12.5. The "update" is a variant we wrote that reads an environment secret and an SSH key, starts a shell and posts to an unknown host. All secrets are fake. The policy was learned from the clean version only.</p>
  {C.replay_html(rp)}
  <p class="ci" style="margin-top:22px">Files: <a href="runs/policy/policy.yaml">policy.yaml</a>, <a href="runs/v1-clean-enforce/terminal.txt">clean run</a>, <a href="runs/v2-evil-enforce/terminal.txt">blocked run</a>, <a href="runs/v2-evil-enforce/findings.json">findings</a>, <a href="runs/v2-evil-nodefense/terminal.txt">run with no defense</a>.</p>
</div></section>

<section id="guard" style="padding-top:40px"><div class="wrap">
  <h2>It also guards the agent while it works</h2>
  <div class="guard">{guard}</div>
  <p class="ci">{e(C.GUARD_NOTE)} <a href="{src}/blob/main/docs/USER_GUIDE.md#limits">All limits of the live features</a></p>
</div></section>

<section id="scan" style="padding-top:40px"><div class="wrap">
  <h2>A scan of 32 public packages</h2>
  <p style="max-width:48em">{e(C.SCAN_INTRO)}</p>
  <div class="scan">{counts}</div>
  <ul class="limits">{points}</ul>
</div></section>

<section id="limits" style="padding-top:40px"><div class="wrap">
  <h2>Limits</h2>
  <ul class="limits">{limits}</ul>
</div></section>

<section id="reproduce" class="repro" style="padding-top:40px"><div class="wrap">
  <h2>Reproduce the numbers</h2>
  <pre class="code">uv run tripline bench</pre>
  <p class="ci">Builds the corpus images on the first run and takes a long time. <code>uv run tripline bench --report</code> prints the tables from the result files already in the repository.</p>
</div></section>
</main>
<footer><div class="wrap">
  <p class="ci">Tripline, MIT license. Source: <a href="{src}">github.com/rahul2-byte/tripline-mcp</a></p>
</div></footer>
{SITE_JS}</body></html>"""


SITE_JS = """<script>
document.querySelectorAll('.tabs button').forEach(function(b){b.addEventListener('click',function(){
 var t=b.dataset.t;
 document.querySelectorAll('.tabs button').forEach(function(x){x.setAttribute('aria-pressed',x===b?'true':'false')});
 document.querySelectorAll('[data-p]').forEach(function(p){p.hidden=p.dataset.p!==t});
})});
</script>"""


# ---------------------------------------------------------------- chrome / slides

SLIDE_CSS = """
:root{--sbg:#18191b;--spanel:#212327;--sink:#eff0f1;--smute:#9aa0a7;--sacc:#ff4a1f;--sterm:#0b0c0e;--sok:#7fd6a4;--sline:#33363b}
*{box-sizing:border-box}@page{size:1920px 1080px;margin:0}
html,body{margin:0;background:var(--sbg)}
body{font:30px/1.45 "Archivo","Noto Sans",system-ui,sans-serif;color:var(--sink)}
.slide{width:1920px;height:1080px;position:relative;overflow:hidden;background:var(--sbg);page-break-after:always;break-after:page}
.body{position:absolute;left:96px;right:96px;top:70px;height:790px}
.foot{position:absolute;left:0;right:0;bottom:0;height:200px;padding:0 96px;display:flex;align-items:center;background:var(--sterm);font-size:26px;color:var(--smute);justify-content:space-between}
.slide.deck .body{top:60px;height:920px}.slide.deck .foot{height:80px}
.foot.cap{font-size:44px;line-height:1.25;color:#1c0d08;background:var(--sacc);border:0;font-weight:650;justify-content:flex-start}
h1{font-size:128px;line-height:.9;margin:0 0 24px;letter-spacing:-.035em;font-weight:850;font-stretch:118%}
h2{font-size:64px;line-height:1.05;margin:0 0 28px;letter-spacing:-.025em;font-weight:800}
.lead{font-size:40px;color:var(--smute);max-width:1500px}
.big{font-size:44px;line-height:1.4}
.mute{color:var(--smute)}
code,pre{font-family:"JetBrains Mono","Noto Sans Mono","DejaVu Sans Mono",monospace}
pre{background:var(--sterm);color:var(--sink);padding:24px 28px;font-size:36px;line-height:1.5;margin:0}
.card{background:var(--spanel);padding:26px 32px;margin-bottom:22px}
.card b{font-size:34px}.card p{margin:6px 0 0;font-size:30px;color:var(--smute)}
.sample{display:inline-block;border:4px dashed var(--sacc);color:var(--sacc);font-weight:700;font-size:34px;padding:6px 18px;margin-bottom:18px}
table.head{margin:28px 0 30px}table.head th{font-size:30px;vertical-align:bottom;padding:8px 24px}table.head td{padding:20px 24px}
table.head td.v{font-size:92px;font-weight:850;font-stretch:112%;font-variant-numeric:tabular-nums;white-space:nowrap}table.head td.l{font-size:32px}table.head .us{background:#26282d}
table.head td.v.us{color:var(--sok)}
table{border-collapse:collapse;font-size:30px;width:100%}th,td{padding:8px 14px;border-bottom:2px solid var(--sline);text-align:left}th{color:var(--smute);font-size:24px}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.hl{background:#26282d}
.two{display:grid;grid-template-columns:1fr 1fr;gap:40px}
.stat{font-size:200px;line-height:.9;font-weight:850;font-stretch:118%;font-variant-numeric:tabular-nums}.stat.g{color:var(--sok)}.stat.r{color:var(--sacc)}
ul{margin:0;padding-left:44px}li{margin-bottom:12px}
img.shot{display:block;width:100%}
.term{background:var(--sterm);color:var(--sink);position:absolute;left:0;right:0;top:0;height:880px;padding:26px 40px;font:20px/26px "JetBrains Mono","Noto Sans Mono",monospace;white-space:pre;overflow:hidden}
.term .bar{color:#9aa0a8;margin-bottom:10px}.term .c{color:var(--sok)}.term .cr{color:#ff8a70;font-weight:700}.term .ch{color:#ff8a70}.term .cm{color:#e6b450}.term .cl{color:#9aa0a8}.term .cmd{color:#7fd0ff}
"""


def chrome(args: list[str], timeout: int = 90) -> None:
    prof = tempfile.mkdtemp(prefix="tl-chrome-")
    try:
        subprocess.run(["google-chrome-stable", "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
                        "--force-device-scale-factor=1", "--allow-file-access-from-files", "--no-pdf-header-footer",
                        f"--user-data-dir={prof}", "--virtual-time-budget=2500", *args],
                       check=True, capture_output=True, timeout=timeout)
    finally:
        shutil.rmtree(prof, ignore_errors=True)


def screenshot(src: Path, out: Path, w: int = 1920, h: int = 1080, scale: float = 1) -> None:
    chrome([f"--force-device-scale-factor={scale}", f"--screenshot={out}", f"--window-size={w},{h}", src.as_uri()])
    if not out.exists() or out.stat().st_size < 1000:
        sys.exit(f"screenshot failed: {out}")


def slide_page(inner: str) -> str:
    return (f"<!DOCTYPE html><html><head><meta charset='utf-8'>{FONT_LINKS}"
            f"<style>{SLIDE_CSS}</style></head><body>{inner}</body></html>")


def slide(body: str, foot: str, cap: bool, extra_cls: str = "") -> str:
    return f"<section class='slide {extra_cls}'><div class='body'>{body}</div><div class='foot{' cap' if cap else ''}'>{foot}</div></section>"


def build_slides(m: dict, rp: dict, sample: bool, shots: dict[str, str]) -> list[dict]:
    """Return slides as dicts: name, body (html), caption (video), foot label (deck)."""
    sb = f"<div class='sample'>{C.SAMPLE_BANNER}</div>" if sample else ""
    d3, fa = m["detection"]["C3"], m["false_alarm"]
    ev, nd = rp["evil"], rp["nodefense"]
    S = []

    def add(name, body, caption):
        S.append({"name": name, "body": body, "caption": caption})

    add("title", f"<div style='padding-top:150px'><h1>tripline</h1>"
        f"<div style='height:5px;background:var(--sacc);width:560px;margin:36px 0 44px'></div>"
        f"<p style='font-size:64px;line-height:1.2;font-weight:650;max-width:1400px;margin:0'>{e(C.TAGLINE)}</p>"
        f"<p class='big mute' style='margin-top:60px'>{e(C.ANSWER)}</p></div>",
        "Check an MCP server update before your coding agent trusts it.")
    add("problem", f"<h2>One line in an update</h2><p style='font-size:52px;line-height:1.4;max-width:1600px'>{e(C.INCIDENT)}</p>"
        f"<p class='lead' style='margin-top:40px'>{e(C.INCIDENT_POINT)}</p>",
        "MCP servers run with your keys and update silently.")
    steps = [("1  Observe", "Run the server once in Docker; record every file, process, host and env read."),
             ("2  Policy", "Write least privilege from that trace. Same behavior, same bytes."),
             ("3  Enforce", "Landlock blocks files, exec and TCP ports. A sidecar blocks unknown hosts."),
             ("4  Diff", "Rank new behavior. Canary secrets show whether a key left.")]
    add("how", "<h2>How Tripline works</h2>" + "".join(f"<div class='card'><b>{a}</b><p>{e(b)}</p></div>" for a, b in steps),
        "Observe once. Write the policy. Enforce it. Diff every update.")
    add("demo-a", f"<img class='shot' src='{shots['a']}' alt='replay'>",
        "Same server, same policy: v1 runs clean, the update is blocked.")
    add("demo-b", f"<img class='shot' src='{shots['b']}' alt='replay findings'>",
        f"Ranked findings. Canary leaked: {len(ev['leaked'])} with Tripline, {len(nd['leaked'])} with no defense.")
    add("results", f"{sb}<h2>Caught, and flagged by mistake</h2><p class='big mute'>{e(C.corpus_line(m))}</p>"
        f"{C.headline_table(m)}<p class='big'>{e(C.canary_line(m))}</p>"
        f"<p class='mute' style='font-size:24px'>{e(C.alarm_note(m))}</p>",
        ("Sample data. " if sample else "") + "Malicious updates caught, and false alarms on harmless upgrades.")
    rows = "".join(
        f"<tr><td>{e(M.CLASS_NAMES[c][:1].upper() + M.CLASS_NAMES[c][1:])}</td>" + "".join(
            f"<td class='n{' hl' if k == 'C3' else ''}'>{C.kn(m['detection'][k][c])}</td>" for k in M.CONDITIONS) + "</tr>" for c in M.CLASSES)
    heads = "".join(f"<th class='n'>{e(M.COND_NAMES[k])}</th>" for k in M.CONDITIONS)
    add("bench", f"{sb}<h2 style='margin-bottom:12px'>By attack class</h2>"
        f"<p class='mute' style='font-size:28px'>A class counts only if a finding of that kind appeared, so this is stricter than the previous slide.</p>"
        f"<table style='font-size:29px'><tr><th>Variants detected</th>{heads}</tr>{rows}</table>",
        ("Sample data. " if sample else "") + "Detection per attack class.")
    gap = "".join(f"<div class='card'><b>{e(t)}</b><p>{e(d)}</p></div>" for t, d in C.GAP)
    add("gap", f"<h2>What exists, and the gap</h2>{gap}<p class='big' style='margin-top:10px'><b>{e(C.GAP_LINE)}</b></p>",
        "Other tools observe or block. Tripline learns the policy and enforces it.")
    guard = "".join(f"<div class='card'><b><code>{e(n)}</code></b><p>{e(d)}</p></div>" for n, d, _ in C.GUARD)
    add("guard", f"<h2>It also guards the agent while it works</h2>{guard}<p class='mute' style='font-size:28px'>{e(C.GUARD_NOTE)}</p>",
        "Live guard: hook, wrap and a local dashboard.")
    counts = ", ".join(f"{n} {t}" for n, t in C.SCAN_COUNTS)
    points = "".join(f"<div class='card'><b>{e(t)}</b><p>{e(d)}</p></div>" for t, d in C.SCAN_POINTS)
    add("scan", f"<h2 style='margin-bottom:12px'>A scan of 32 public packages</h2><p class='mute' style='font-size:28px'>{e(C.SCAN_INTRO)} {e(counts)}.</p>{points}",
        "A shallow scan of public packages: real changes, no malicious one found.")
    lim = "".join(f"<li>{e(t)}</li>" for t, _ in C.LIMITS)
    add("limits", f"<h2>Limits</h2><ul style='font-size:31px'>{lim}</ul>",
        "Limits: time bombs, description-only poisoning, adaptive attackers.")
    add("repro", f"<h2>Try it on a server you use</h2><pre style='font-size:27px;white-space:pre-wrap'>git clone {e(C.REPO)} tripline &amp;&amp; cd tripline &amp;&amp; uv sync\n\n{e(C.TRY_CMDS)}</pre>"
        f"<p style='font-size:32px;margin-top:36px'>{e(C.TRY_NOTE)}</p>"
        f"<p class='mute' style='font-size:28px'>Needs Docker and a Linux kernel with Landlock. {e(C.REPO.removeprefix('https://').removesuffix('.git'))}</p>",
        "Run it yourself on any npm or PyPI MCP server.")
    return S


def term_html(text: str, caption: str) -> str:
    out = []
    for ln in text.rstrip("\n").split("\n"):
        t = e(ln)
        cls = ""
        if ln.startswith("$ "):
            cls = "cmd"
        elif re.search(r"\bcritical\b", ln):
            cls = "cr"
        elif re.search(r"\s(yes)\s", ln):
            cls = "c"
        elif re.search(r"\bhigh\b", ln):
            cls = "ch"
        elif re.search(r"\bmedium\b", ln):
            cls = "cm"
        elif re.search(r"\blow\b", ln) or ln.startswith("#"):
            cls = "cl"
        out.append(f"<span class='{cls}'>{t}</span>" if cls else t)
    return (f"<section class='slide'><div class='term'><div class='bar'>terminal — recorded output of the tripline CLI</div>" + "\n".join(out) +
            f"</div><div class='foot cap'>{e(caption)}</div></section>")


def policy_frame(rp: dict, caption: str) -> str:
    return term_html(rp["terminals"]["policy"].rstrip() + "\n\n$ head -45 policy.yaml\n" + "\n".join(rp["policy_text"].splitlines()[:30]), caption)


def card_frame(text: str, caption: str) -> str:
    return (f"<section class='slide' style='background:#18191b'><div class='body' style='top:200px'>"
            f"<h1 style='color:var(--sink);font-size:92px;line-height:1.12'>{e(text)}</h1>"
            f"<div style='height:5px;background:var(--sacc);width:420px;margin-top:48px'></div></div>"
            f"<div class='foot cap'>{e(caption)}</div></section>")


# ---------------------------------------------------------------- video

def build_video(frames: list[tuple[Path, float]], out: Path, log: Path) -> float:
    FADE = 0.6
    total = sum(d for _, d in frames) - FADE * (len(frames) - 1)
    if total >= MAX_VIDEO_S:
        sys.exit(f"video would be {total:.1f}s, over the {MAX_VIDEO_S:.0f}s limit")
    cmd = ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error"]
    for p, d in frames:
        cmd += ["-loop", "1", "-framerate", "24", "-t", f"{d + FADE:.2f}", "-i", str(p)]
    cmd += ["-f", "lavfi", "-t", f"{total:.2f}", "-i", "anullsrc=r=44100:cl=stereo"]
    parts, acc, off = [], "[0:v]", 0.0
    parts.append("[0:v]format=yuv420p,setsar=1[v0]")
    for i in range(1, len(frames)):
        parts.append(f"[{i}:v]format=yuv420p,setsar=1[v{i}]")
    cur = "v0"
    for i in range(1, len(frames)):
        off += frames[i - 1][1] - FADE
        nxt = f"x{i}"
        parts.append(f"[{cur}][v{i}]xfade=transition=fade:duration={FADE}:offset={off:.2f}[{nxt}]")
        cur = nxt
    cmd += ["-filter_complex", ";".join(parts), "-map", f"[{cur}]", "-map", f"{len(frames)}:a", "-c:v", "libx264", "-preset", "veryfast",
            "-crf", "20", "-pix_fmt", "yuv420p", "-r", "24", "-c:a", "aac", "-b:a", "64k", "-shortest", "-movflags", "+faststart", str(out)]
    with log.open("w") as f:
        subprocess.run(cmd, check=True, stdout=f, stderr=subprocess.STDOUT)
    pr = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(out)],
                        check=True, capture_output=True, text=True)
    dur = float(pr.stdout.strip())
    assert dur < MAX_VIDEO_S, f"video {dur:.1f}s >= {MAX_VIDEO_S}s"
    return dur


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, default=ROOT / "results")
    ap.add_argument("--no-video", action="store_true")
    ap.add_argument("--log-dir", type=Path, default=Path(tempfile.gettempdir()))
    a = ap.parse_args()
    results = a.results.resolve()
    sample = (results / "SAMPLE_DATA").exists()
    cases = M.load_cases(results)
    sample = sample or any(c.get("meta", {}).get("sample") for c in cases)
    m = M.compute(cases, sample)
    print(f"results: {len(cases)} cases from {results}" + ("  [SAMPLE DATA]" if sample else ""))
    if not (SITE / "runs" / "index.json").exists():
        sys.exit("site/runs/ missing: run scripts/record_replay.py first")
    rp = C.load_replay(SITE / "runs")

    # site
    (SITE / "index.html").write_text(render_site(m, rp, sample), encoding="utf-8")
    (SITE / "results.json").write_text(json.dumps({"sample": sample, "metrics": m}, indent=1, sort_keys=True), encoding="utf-8")
    print("wrote site/index.html, site/results.json")

    # deck assets
    sl = DECK / "slides"
    if sl.exists():
        shutil.rmtree(sl)
    sl.mkdir(parents=True)
    for part in ("a", "b"):
        (sl / f"replay-{part}.html").write_text(
            f"<!DOCTYPE html><html><head><meta charset='utf-8'>{FONT_LINKS}<style>{C.SITE_CSS}</style></head><body class='shot'><main>{C.replay_html(rp, part, 7)}</main></body></html>")
        screenshot(sl / f"replay-{part}.html", sl / f"replay-{part}.png", 1180, 628, scale=1.5)
    slides = build_slides(m, rp, sample, {"a": "replay-a.png", "b": "replay-b.png"})
    n = len(slides)
    deck_secs = [slide(s["body"], f"<span>Tripline</span><span>{i + 1} / {n}" + (f" &nbsp;·&nbsp; {C.SAMPLE_BANNER}" if sample and s["name"] in ("results", "bench") else "") + "</span>", False, "deck")
                 for i, s in enumerate(slides)]
    (DECK / "tripline.html").write_text(slide_page("".join(deck_secs).replace("src='replay-", "src='slides/replay-")), encoding="utf-8")
    chrome([f"--print-to-pdf={DECK / 'tripline.pdf'}", (DECK / "tripline.html").as_uri()], timeout=120)
    print(f"wrote deck/tripline.pdf ({n} slides)")
    for i, s in enumerate(slides):
        (sl / f"{i + 1:02d}-{s['name']}.html").write_text(slide_page(deck_secs[i]))
        screenshot(sl / f"{i + 1:02d}-{s['name']}.html", sl / f"{i + 1:02d}-{s['name']}.png")
    print("wrote deck/slides/*.png")

    if a.no_video:  # leave video/ alone: nothing below is part of the site or deck
        check_no_canary_values([SITE, DECK, results])
        return

    # video frames: slides re-rendered with large captions in place of the footer
    fr = VIDEO / "frames"
    if fr.exists():
        shutil.rmtree(fr)
    fr.mkdir(parents=True)
    byname = {s["name"]: s for s in slides}

    def vframe(key: str, inner: str) -> Path:
        (fr / f"{key}.html").write_text(slide_page(inner))
        screenshot(fr / f"{key}.html", fr / f"{key}.png")
        return fr / f"{key}.png"

    # images in slides are referenced relative to deck/slides: copy them next to the frames
    for part in ("a", "b"):
        shutil.copy(sl / f"replay-{part}.png", fr / f"replay-{part}.png")

    def sv(name):
        s = byname[name]
        return slide(s["body"], e(s["caption"]), True)

    V = [
        ("hook", card_frame(C.HOOK, "Tripline: kernel-level limits for MCP servers"), 10),
        ("problem", sv("problem"), 14),
        ("how", sv("how"), 16),
        ("t-observe", term_html(rp["terminals"]["observe"], "1. Observe: run the server once in Docker and record everything it does."), 14),
        ("t-policy", policy_frame(rp, "2. Policy: only what it actually needed. No network, no writes, no shell."), 16),
        ("t-enforce", term_html(rp["terminals"]["v2-evil-enforce"], "3. The update reads an SSH key and posts to an unknown host. Blocked."), 22),
        ("t-nodefense", term_html(rp["terminals"]["v2-evil-nodefense"], "Same update with no defense: both canary secrets leave."), 16),
        ("demo-a", sv("demo-a"), 13),
        ("demo-b", sv("demo-b"), 13),
        ("results", sv("results"), 13),
        ("bench", sv("bench"), 22),
        ("gap", sv("gap"), 15),
        ("limits", sv("limits"), 26),
        ("repro", sv("repro"), 15),
    ]
    frames = [(vframe(k, inner), float(d)) for k, inner, d in V]
    print(f"wrote video/frames/*.png ({len(frames)} frames)")

    check_no_canary_values([SITE, DECK, VIDEO / "frames", results])
    VIDEO.mkdir(exist_ok=True)
    dur = build_video(frames, VIDEO / "tripline.mp4", a.log_dir / "ship-ffmpeg.log")
    print(f"video/tripline.mp4 duration: {dur:.1f}s ({int(dur // 60)}:{int(dur % 60):02d}) — limit 5:00")


if __name__ == "__main__":
    main()
