"use strict";
// Every value from the API may have been written by a hostile MCP server. It reaches the page only
// through h() / s(), which create text nodes and set attributes this file names itself.

const MAX_ROWS = 300;
const DECISIONS = { allow: "allowed", warn: "warned", block: "blocked", info: "info" };
const RULES = {
  "sensitive-path": "The call names a file or folder that holds credentials or keys.",
  "path-denied": "The path is on your deny list.",
  "dangerous-command": "The command matches a destructive or risky pattern.",
  "tool-denied": "The tool is on your deny list.",
  "tool-not-allowed": "The tool is not on your allow list.",
  "secret-in-arguments": "What was sent to the tool looks like a key, token or password.",
  "secret-in-result": "What the tool sent back looks like a secret.",
  "outside-workspace": "The write lands outside the project folder.",
  "unknown-tool": "The server never listed a tool with this name.",
  "invalid-arguments": "The arguments do not fit the tool's declared input format.",
  "description-changed": "The tool's description differs from the one seen earlier.",
  "unsupported-claim": "Recorded facts contradict or do not support what the agent stated.",
  "self-protection": "The action would switch off or remove Tripline itself.",
};
const FILTERS = ["agent", "model", "server", "decision", "severity"];
const $ = (id) => document.getElementById(id);

function build(el, attrs, children) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
const h = (tag, attrs, ...children) => build(document.createElement(tag), attrs, children);
const s = (tag, attrs, ...children) => build(document.createElementNS("http://www.w3.org/2000/svg", tag), attrs, children);

async function api(path) {
  const r = await fetch(authed(path));
  const body = await r.json();
  if (!r.ok) throw new Error(body.error || r.statusText);
  return body;
}

// the server requires the per-run token from the startup URL on every request; the page
// gets it from the meta tag the server embeds in index.html
const TOKEN = document.querySelector('meta[name="tripline-token"]')?.content || "";
const authed = (path) => path + (path.includes("?") ? "&" : "?") + "token=" + encodeURIComponent(TOKEN);

const time = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour12: false });
const when = (ts) => {
  const d = new Date(ts * 1000);
  return d.toDateString() === new Date().toDateString() ? time(ts) : d.toLocaleDateString() + " " + time(ts);
};
const tag = (decision) => h("span", { class: "tag " + decision }, DECISIONS[decision] || decision);
const sevTag = (sev) => sev ? h("span", { class: "tag " + sev }, sev) : null;
const toolName = (e) => [e.server, e.tool].filter(Boolean).join(" / ") || e.kind.replace(/_/g, " ");
const link = (hash, text) => h("a", { href: hash }, text);
const feedLink = (params, text) => link("#/live?" + new URLSearchParams(params), text);

function table(headers, rows, cls) {
  return h("div", { class: "scroll" }, h("table", { class: cls },
    h("thead", null, h("tr", null, headers.map((t) => h("th", { scope: "col", class: t[1] }, t[0])))),
    h("tbody", null, rows)));
}
const cells = (values) => values.map((v) => v instanceof HTMLTableCellElement ? v : h("td", null, v));
const num = (v) => h("td", { class: "num" }, v || 0);

// ---------- state ----------
const state = { page: "", ident: "", filters: {}, rows: [], last: 0, paused: false, held: 0, stats: null, stream: null };

// ---------- event detail ----------
function facts(pairs) {
  return h("dl", { class: "facts" }, pairs.filter((p) => p[1]).map(([k, v]) => [h("dt", null, k), h("dd", null, v)]));
}
const json = (v) => h("pre", null, typeof v === "string" ? v : JSON.stringify(v, null, 2));

function showEvent(e) {
  const d = e.detail || {};
  const asked = d.args ?? d.arguments ?? d.input ?? d.claim;
  const reason = typeof d.reason === "string" ? d.reason : "";
  const verdict = e.decision === "block" ? "Tripline blocked this: it was refused."
    : e.decision === "warn" ? "Tripline let this through and flagged it."
    : e.decision === "allow" ? "Tripline checked this and allowed it."
    : "Recorded only; there was nothing to decide.";
  $("detail-title").textContent = "Event " + e.id + ": " + toolName(e);
  $("detail-body").replaceChildren(
    h("h3", null, "What was asked"),
    h("p", { class: "mono wrap" }, e.summary || "(no summary recorded)"),
    asked !== undefined ? json(asked) : "",
    h("h3", null, "What Tripline decided"),
    h("p", null, tag(e.decision), " ", sevTag(e.severity), " ", verdict),
    h("h3", null, "Rule and why"),
    e.rule ? h("p", null, h("code", null, e.rule), " ", RULES[e.rule] || "") : h("p", { class: "muted" }, "No rule matched."),
    reason ? h("p", null, "Reason recorded: ", reason) : "",
    h("h3", null, "Where it came from"),
    facts([["Time", new Date(e.ts * 1000).toLocaleString()], ["Agent", e.agent], ["Model", e.model],
      ["MCP server", e.server || "none (the agent's own tool)"], ["Tool", e.tool], ["Recorded by", e.source], ["Kind", e.kind]]),
    h("p", null, link("#/sessions/" + encodeURIComponent(e.session), "See the whole session")),
    h("details", null, h("summary", null, "Full stored record"), json(e)));
  if (!$("detail").open) $("detail").showModal();
}

const openButton = (e) => h("button", { type: "button", class: "link", onclick: (ev) => { ev.stopPropagation(); showEvent(e); } },
  e.summary || toolName(e));

function eventRow(e) {
  return h("tr", { class: "click", onclick: () => showEvent(e) }, cells([
    h("td", { class: "nowrap mono" }, when(e.ts)),
    h("td", null, tag(e.decision)),
    h("td", null, e.agent),
    h("td", { class: "mono wrap" }, toolName(e)),
    h("td", { class: "what" }, openButton(e)),
    h("td", { class: "mono" }, e.rule),
  ]));
}

// ---------- live page ----------
const matches = (e) => Object.entries(state.filters).every(([k, v]) => e[k] === v);

function renderFeed() {
  const rows = state.rows.slice(0, MAX_ROWS);
  const focused = document.activeElement?.closest("#feed tr")?.dataset.id;
  $("feed").replaceChildren(...rows.map((e) => { const tr = eventRow(e); tr.dataset.id = e.id; return tr; }));
  if (focused) $("feed").querySelector(`tr[data-id="${Number(focused)}"] button`)?.focus({ preventScroll: true });
  $("feed-note").textContent = !rows.length ? "No events match these filters."
    : "Newest first. Showing " + rows.length + " events" + (rows.length === MAX_ROWS ? " (the newest " + MAX_ROWS + "; filter to narrow down)." : ".");
}

let feedRequest = 0;
async function loadFeed() {
  const mine = ++feedRequest;
  const q = new URLSearchParams({ ...state.filters, newest: 1, limit: MAX_ROWS });
  const { events } = await api("/api/events?" + q);
  if (mine !== feedRequest) return;
  state.rows = events.reverse();
  state.held = 0;
  renderFeed();
  renderPause();
}

function renderPause() {
  const b = $("pause");
  b.setAttribute("aria-pressed", state.paused);
  b.textContent = state.paused ? "Resume" + (state.held ? " (" + state.held + " new)" : "") : "Pause";
}

let pendingRender = 0;
function onEvent(e) {
  state.last = Math.max(state.last, e.id);
  refreshSoon();
  if (state.page !== "live" || !matches(e)) return;
  if (state.paused) { state.held++; renderPause(); return; }
  if (state.rows.some((r) => r.id === e.id)) return;
  state.rows.unshift(e);
  state.rows.length = Math.min(state.rows.length, MAX_ROWS);
  pendingRender ||= setTimeout(() => { pendingRender = 0; renderFeed(); }, 200);
}

function connect() {
  if (state.stream) return;
  state.stream = new EventSource(authed("/api/stream?after=" + state.last));
  const conn = $("conn");
  state.stream.onopen = () => { conn.textContent = "Updating live"; conn.className = ""; };
  state.stream.onerror = () => { conn.textContent = "Disconnected, retrying"; conn.className = "down"; };
  state.stream.onmessage = (m) => onEvent(JSON.parse(m.data));
}

function fillFilters() {
  const names = (key) => (state.stats?.[key] || []).map((r) => r.name).filter(Boolean).sort();
  const options = { agent: names("agents"), model: names("models"), server: names("servers"),
    decision: ["block", "warn", "allow", "info"], severity: ["critical", "high", "medium", "low"] };
  for (const name of FILTERS) {
    const select = $("filters").elements[name];
    if (select === document.activeElement) continue;
    const current = state.filters[name] || "";
    const values = current && !options[name].includes(current) ? [current, ...options[name]] : options[name];
    select.replaceChildren(h("option", { value: "" }, "Any"),
      ...values.map((v) => h("option", { value: v }, name === "decision" ? DECISIONS[v] || v : v)));
    select.value = current;
  }
}

function renderStats() {
  const t = state.stats.total;
  $("stats").replaceChildren(...[["Sessions", t.sessions, ""], ["Tool calls", t.calls, ""],
    ["Blocked", t.blocked, "block"], ["Warned", t.warned, "warn"]].map(([label, n, cls]) =>
    h("div", { class: cls }, h("dt", null, label), h("dd", null, n.toLocaleString()))));
}

const duration = (sec) => sec < 60 ? sec + " s" : sec < 3600 ? sec / 60 + " min" : sec < 86400 ? sec / 3600 + " h" : sec / 86400 + " d";

function renderChart() {
  const { buckets, step } = state.stats.activity;
  const W = Math.max(300, $("chart").clientWidth || 900), H = 160, L = 34, B = 20, T = 6;
  const total = (b) => b.allow + b.info + b.warn + b.block;
  const max = Math.max(1, ...buckets.map(total));
  const top = max <= 4 ? max : Math.ceil(max / 4) * 4;
  const y = (n) => T + (H - T - B) * (1 - n / top);
  const slot = (W - L) / Math.max(buckets.length, 1);
  const bw = Math.min(24, Math.max(1, slot - 2));
  const read = h("p", { class: "chart-read" });
  const span = step < 86400 ? time : (t) => new Date(t * 1000).toLocaleDateString();
  const describe = (b) => `${when(b.t)}, ${duration(step)}: ${b.allow + b.info} allowed, ${b.warn} warned, ${b.block} blocked`;
  const hint = `Each bar is ${duration(step)} of activity. Point at a bar for its counts.`;
  read.textContent = hint;
  const marks = [];
  for (const f of top > 1 ? [0, top / 2, top] : [0, top]) {
    if (!Number.isInteger(f)) continue;
    marks.push(s("line", { class: "grid", x1: L, x2: W, y1: y(f), y2: y(f) }),
      s("text", { x: L - 6, y: y(f) + 4, "text-anchor": "end" }, f));
  }
  buckets.forEach((b, i) => {
    const x = L + i * slot + (slot - bw) / 2;
    let below = 0;
    for (const [cls, n] of [["allow", b.allow + b.info], ["warn", b.warn], ["block", b.block]]) {
      if (!n) continue;
      const height = y(below) - y(below + n);
      marks.push(s("rect", { class: cls, x, y: y(below + n), width: bw, height: Math.max(1, height - (below ? 2 : 0)), rx: 1 }));
      below += n;
    }
    marks.push(s("rect", { class: "hit", x: L + i * slot, y: T, width: slot, height: H - T - B,
      onmouseenter: () => { read.textContent = describe(b); }, onmouseleave: () => { read.textContent = hint; } },
      s("title", null, describe(b))));
  });
  if (buckets.length) {
    marks.push(s("text", { x: L, y: H - 4 }, span(buckets[0].t)),
      s("text", { x: W, y: H - 4, "text-anchor": "end" }, span(buckets[buckets.length - 1].t + step)));
  }
  $("chart").replaceChildren(s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img",
    "aria-label": "Allowed, warned and blocked events over time. The same numbers are in the table below." }, marks), read);
  $("chart-table").replaceChildren(table([["Start"], ["Allowed", "num"], ["Warned", "num"], ["Blocked", "num"]],
    buckets.filter(total).slice(-100).reverse().map((b) => h("tr", null, cells([when(b.t), num(b.allow + b.info), num(b.warn), num(b.block)])))));
}

// ---------- agents & models ----------
function renderAgents() {
  const st = state.stats;
  const group = (title, column, key, rows) => h("div", { class: "panel" }, h("h2", null, title),
    table([[column], ["Events", "num"], ["Tool calls", "num"], ["Warned", "num"], ["Blocked", "num"]],
      rows.map((r) => h("tr", null, cells([r.name ? feedLink({ [key]: r.name }, r.name) : "none (the agent's own tools)",
        num(r.events), num(r.calls), num(r.warned), num(r.blocked)])))));
  const who = st.usage.slice(0, MAX_ROWS).map((r) => {
    const params = Object.fromEntries(["agent", "model", "server"].filter((k) => r[k]).map((k) => [k, r[k]]));
    return h("tr", null, cells([feedLink(params, r.agent), r.model, r.server || "none",
      h("td", { class: "mono wrap" }, r.tool || "(no tool)"), num(r.calls), num(r.warned), num(r.blocked),
      h("td", { class: "nowrap" }, when(r.last))]));
  });
  $("agents").replaceChildren(...(st.total.events ? [
    group("By agent", "Agent", "agent", st.agents), group("By model", "Model", "model", st.models),
    group("By MCP server", "MCP server", "server", st.servers),
    h("div", { class: "panel" }, h("h2", null, "Who did what"), h("p", { class: "muted" }, "Most blocked first."),
      table([["Agent"], ["Model"], ["MCP server"], ["Tool"], ["Calls", "num"], ["Warned", "num"], ["Blocked", "num"], ["Last seen"]], who)),
  ] : [h("p", null, "No events yet. ", link("#/live", "See how to record the first one."))]));
}

// ---------- sessions ----------
async function renderSessions() {
  const id = state.ident;
  $("sessions-title").textContent = id ? "Session " + id : "Sessions";
  if (!id) {
    const { sessions } = await api("/api/sessions");
    if (state.page !== "sessions" || state.ident) return;
    $("sessions").replaceChildren(sessions.length ? h("div", { class: "panel" },
      table([["Session"], ["Agent"], ["Model"], ["MCP servers"], ["Started"], ["Last event"], ["Calls", "num"], ["Warned", "num"], ["Blocked", "num"]],
        sessions.map((r) => h("tr", null, cells([
          h("td", { class: "mono wrap" }, link("#/sessions/" + encodeURIComponent(r.session), r.session)),
          r.agent, r.model, r.server || "none", when(r.started), when(r.last), num(r.calls), num(r.warned), num(r.blocked)])))))
      : h("p", null, "No sessions yet. ", link("#/live", "See how to record the first one.")));
    return;
  }
  const { events } = await api("/api/events?" + new URLSearchParams({ session: id, newest: 1, limit: MAX_ROWS }));
  if (state.page !== "sessions" || state.ident !== id) return;
  if (!events.length) { $("sessions").replaceChildren(h("p", null, "No events for this session.")); return; }
  const start = events[0].ts, length = events[events.length - 1].ts - start;
  const x = (e) => 8 + (length ? (e.ts - start) / length : 0.5) * 984;
  $("sessions").replaceChildren(
    h("p", null, link("#/sessions", "All sessions"), " · ", feedLink({ session: id }, "Open in the live feed")),
    h("div", { class: "panel" }, h("h2", null, "Timeline"),
      h("p", { class: "muted" }, `${events.length}${events.length === MAX_ROWS ? " newest" : ""} events over ${Math.round(length)} seconds, oldest first.`),
      s("svg", { class: "strip", viewBox: "0 0 1000 28", preserveAspectRatio: "none", "aria-hidden": "true" },
        s("line", { class: "grid", x1: 0, x2: 1000, y1: 14, y2: 14 }),
        events.map((e) => s("rect", { class: e.decision, x: x(e) - 2, width: 4,
          y: e.decision === "block" ? 2 : e.decision === "warn" ? 6 : 10, height: e.decision === "block" ? 24 : e.decision === "warn" ? 16 : 8 }))),
      table([["After start", "num"], ["Decision"], ["Server / tool"], ["What happened"], ["Rule"]],
        events.map((e) => h("tr", { class: "click", onclick: () => showEvent(e) }, cells([
          h("td", { class: "num mono" }, "+" + (e.ts - start).toFixed(1) + " s"), tag(e.decision),
          h("td", { class: "mono wrap" }, toolName(e)), h("td", { class: "wrap" }, openButton(e)), h("td", { class: "mono" }, e.rule)]))))));
}

// ---------- recorded runs ----------
const BLOCKED = (b) => b === true ? h("span", { class: "tag block" }, "blocked") : b === false
  ? h("span", { class: "tag warn" }, "not blocked") : h("span", { class: "tag" }, "unknown");

async function renderRuns() {
  const id = state.ident;
  const box = $("runs");
  if (!id) {
    $("runs-title").textContent = "Recorded runs";
    const { runs, roots } = await api("/api/runs");
    if (state.page !== "runs" || state.ident) return;
    runs.sort((a, b) => (b.time || 0) - (a.time || 0));
    box.replaceChildren(runs.length ? h("div", { class: "panel" },
      table([["Run"], ["Server"], ["Mode"], ["Findings", "num"], ["Blocked", "num"], ["By severity"], ["Workload"], ["Recorded"]],
        runs.map((r) => h("tr", null, cells([
          h("td", { class: "wrap" }, link("#/runs/" + encodeURIComponent(r.id), r.name)),
          r.trace ? r.trace.server + " " + r.trace.version : "unknown", r.trace?.mode || "unknown",
          h("td", { class: "num" }, r.findings ?? "not checked"), h("td", { class: "num" }, r.blocked ?? ""),
          h("td", null, r.error ? "unreadable: " + r.error : ["critical", "high", "medium", "low"].filter((k) => r.severities[k]).map((k) => [sevTag(k), " " + r.severities[k] + " "])),
          r.trace?.total != null ? r.trace.passed + "/" + r.trace.total + " calls ok" : "",
          r.time ? when(r.time) : ""])))))
      : h("div", { class: "empty" }, h("h2", null, "No recorded runs found"),
        h("p", null, "Looked in: ", h("code", null, roots.join(", "))),
        h("p", null, "Record one (needs Docker), or point the dashboard at your output folder:"),
        h("pre", null, "tripline observe --server mcp-server-time --version 2026.12.5 --out runs/v1\ntripline policy runs/v1/trace.json -o runs/policy.yaml\ntripline run --variant evil-a1a2a3a4 --policy runs/policy.yaml --out runs/evil"),
        h("pre", null, "tripline ui --runs <folder>")));
    return;
  }
  const r = await api("/api/runs/" + encodeURIComponent(id));
  if (state.page !== "runs" || state.ident !== id) return;
  $("runs-title").textContent = "Run " + r.name;
  const t = r.trace, list = Array.isArray(r.findings) ? r.findings : null;
  box.replaceChildren(
    h("p", null, link("#/runs", "All recorded runs")),
    facts([["Folder", r.path], ["Server", t && t.server + " " + t.version], ["Mode", t?.mode],
      ["Workload", t?.total != null ? t.passed + " of " + t.total + " calls succeeded" : ""],
      ["Recorded events", t && Object.entries(t.event_counts).map(([k, v]) => k + " " + v).join(", ")],
      ["Problem", r.error]]),
    h("div", { class: "panel" }, h("h2", null, "Findings"),
      !list ? h("p", null, "This run has no readable findings.json, so it was not checked against a policy. That is not the same as clean.")
      : !list.length ? h("p", null, "No findings: the recorded behaviour stayed within the policy.")
      : [h("p", { class: "muted" }, `${list.length} findings, most serious first; ${r.blocked} blocked.`),
        table([["#", "num"], ["Severity"], ["Rule"], ["What"], ["Outcome"], ["Evidence"]],
          list.slice(0, MAX_ROWS).map((f) => h("tr", null, cells([num(f.rank), sevTag(f.severity), h("td", { class: "mono" }, f.rule),
            h("td", { class: "mono wrap" }, f.item), BLOCKED(f.blocked),
            h("td", { class: "wrap" }, f.note, h("ul", null, f.evidence.map((x) => h("li", { class: "mono" }, x))))]))))]));
}

// ---------- routing and refresh ----------
const RENDER = {
  live: () => { fillFilters(); renderStats(); renderChart(); },
  agents: () => renderAgents(),
  sessions: () => renderSessions(),
  runs: () => renderRuns(),
  how: () => {},
};

async function refresh() {
  state.stats = await api("/api/stats?window=" + $("window").value);
  $("demo").hidden = !state.stats.demo;
  const none = state.stats.total.events === 0;
  $("empty").hidden = !none;
  $("live").hidden = none;
  for (const el of document.querySelectorAll(".dbpath")) el.textContent = state.stats.database;
}

function fail(err) {
  $("conn").textContent = "Error: " + err.message;
  $("conn").className = "down";
}

let soon = 0;
function refreshSoon() {
  soon ||= setTimeout(async () => {
    soon = 0;
    try {
      await refresh();
      // the runs and how pages do not depend on live events
      // rebuilding the agents or sessions tables would drop keyboard focus, so wait while something there has it
      const busy = state.page !== "live" && $("main").querySelector("section:not([hidden]) :focus-visible");
      if (["live", "agents", "sessions"].includes(state.page) && !busy) {
        await RENDER[state.page]();
      }
    } catch (e) { fail(e); }
  }, 1500);
}

async function route() {
  const [path, query] = location.hash.replace(/^#\/?/, "").split("?");
  const [page, ...rest] = path.split("/");
  state.page = Object.hasOwn(RENDER, page) ? page : "live";
  try { state.ident = decodeURIComponent(rest.join("/")); } catch { state.ident = ""; }
  const params = new URLSearchParams(query);
  state.filters = Object.fromEntries([...FILTERS, "session"].filter((k) => params.get(k)).map((k) => [k, params.get(k)]));
  if ($("detail").open) $("detail").close();
  for (const p of Object.keys(RENDER)) $("page-" + p).hidden = p !== state.page;
  for (const a of document.querySelectorAll("nav a")) {
    a.toggleAttribute("aria-current", false);
    if (a.hash === "#/" + state.page) a.setAttribute("aria-current", "page");
  }
  document.title = "Tripline: " + document.querySelector('nav a[aria-current="page"]').textContent;
  $("extra-filter").hidden = !state.filters.session;
  $("extra-filter").textContent = state.filters.session ? "Only session " + state.filters.session : "";
  window.scrollTo(0, 0);
  try {
    await refresh();
    await RENDER[state.page]();
    if (state.page === "live") await loadFeed();
  } catch (e) { fail(e); }
}

function setTheme(theme) {
  if (theme === "auto") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme;
  $("theme").textContent = "Theme: " + theme;
  try { localStorage.setItem("theme", theme); } catch { /* private window: the choice lasts for this page */ }
}

async function start() {
  let theme = "auto";
  try { theme = localStorage.getItem("theme") || "auto"; } catch { /* storage unavailable */ }
  setTheme(theme);
  $("theme").addEventListener("click", () => {
    const order = ["auto", "light", "dark"];
    theme = order[(order.indexOf(theme) + 1) % 3];
    setTheme(theme);
  });
  $("close").addEventListener("click", () => $("detail").close());
  $("skip").addEventListener("click", (e) => { e.preventDefault(); $("main").focus(); });
  $("window").addEventListener("change", () => refresh().then(renderChart).catch(fail));
  $("pause").addEventListener("click", () => {
    state.paused = !state.paused;
    renderPause();
    if (!state.paused) loadFeed().catch(fail);
  });
  $("filters").addEventListener("submit", (e) => e.preventDefault());
  $("filters").addEventListener("change", () => {
    const next = { ...state.filters };
    for (const name of FILTERS) {
      const v = $("filters").elements[name].value;
      if (v) next[name] = v; else delete next[name];
    }
    // the address bar holds the filters, so a filtered view can be bookmarked
    history.replaceState(null, "", "#/live?" + new URLSearchParams(next));
    state.filters = next;
    loadFeed().catch(fail);
  });
  $("filters").addEventListener("reset", (e) => { e.preventDefault(); location.hash = "#/live"; });
  window.addEventListener("hashchange", route);
  window.addEventListener("resize", () => { if (state.page === "live" && state.stats) renderChart(); });
  try {
    const { events } = await api("/api/events?newest=1&limit=1");
    state.last = events.length ? events[0].id : 0;
  } catch (e) { fail(e); }
  connect();
  await route();
  setInterval(refreshSoon, 15000);
}

start();
