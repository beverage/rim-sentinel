// The feed page. Every string from a mod (title, About.xml fields, file names) is set as text,
// never parsed as markup: the mods this watches are the untrusted party.
//
// The page shows one time window, by scan time. The server sends its rows a page at a time,
// newest first, and its counts over the whole window; the page holds only the rows it has loaded,
// and asks for the next page before the reader reaches the end of them.
"use strict";

const ASK_MS = 4000;
// A request with no answer by then counts as failed, so one stuck request cannot stop the page asking.
const ASK_TIMEOUT_MS = 10000;
// When the page has not finished a request for this long, its header says the page is not updating
// rather than ageing the last answer.
const STALE_MS = 30000;
const QUIET_AMBER_MIN = 30;
const QUIET_RED_MIN = 120;
const PAGE_ROWS = 50;
// The next page loads once the end of the list is this close below the bottom of the screen.
const PREFETCH_PX = 1600;
const SEARCH_MS = 250;

const LEVELS = {
  alert: { label: "Alert", tab: "Alerts" },
  gain: { label: "Gained", tab: "Gained" },
  new: { label: "New", tab: "New" },
  first: { label: "First seen", tab: "First seen" },
  quiet: { label: "No gain", tab: null },
  carried: { label: "Code unchanged", tab: null },
};
// The server counts and filters by the same tests.
const TABS = [
  { id: "all", label: "All", has: () => true },
  { id: "alert", label: "Alerts", has: (e) => e.level === "alert" },
  { id: "gain", label: "Gained", has: (e) => e.level === "gain" },
  // New and First seen go by the seen state, so an alert or gained row is listed here as well.
  { id: "new", label: "New", has: (e) => seen(e) === "new" },
  { id: "first", label: "First seen", has: (e) => seen(e) === "first" },
  { id: "quiet", label: "Quiet", has: (e) => e.level === "quiet" || e.level === "carried" },
];
// The histogram's stack, bottom to top as drawn: each version once, by level.
const STACK = [
  { id: "quiet", label: "Quiet" },
  { id: "first", label: "First seen" },
  { id: "new", label: "New" },
  { id: "gain", label: "Gained" },
  { id: "alert", label: "Alert" },
];
const RANGES = [
  { id: "1h", label: "1 h", name: "Last hour" },
  { id: "24h", label: "24 h", name: "Last 24 hours" },
  { id: "7d", label: "7 d", name: "Last 7 days" },
  { id: "30d", label: "30 d", name: "Last 30 days" },
  { id: "all", label: "All", name: "All time" },
];
const DEFAULT_RANGE = "24h";
// Plain names for the capability classes the alert readout counts; any other class shows its key.
const CLASS_NAME = {
  process: "Process calls",
  network: "Network access",
  native: "Native code",
  "bundled-interpreter": "Bundled interpreter",
  "script-file": "Script files",
  "shell-string": "Shell strings",
  mining: "Mining strings",
  package: "Package ID",
};
const EVENT_LABEL = {
  alert: "alert",
  gain: "gained",
  "new-host": "new host",
  "new-assembly": "new assembly",
  "first-code": "first code",
  repost: "shared with",
};

const state = {
  boot: null,
  seq: 0,
  status: null,
  serverUp: null,
  asking: false,
  askedAt: 0,
  askTimer: 0,
  // The window: { range: "24h" } (the last 24 hours, live), { range: "all" }, { from, to } (fixed)
  // or { from, to: null } (live since a time). Epoch seconds.
  win: { range: DEFAULT_RANGE },
  tab: "all",
  q: "",
  // Bumped whenever the window, tab or search changes, so an answer for the last one is dropped.
  gen: 0,
  ready: false,
  rows: new Map(),
  last: null,
  cursor: null,
  more: false,
  waiting: false,
  // How far back the server's history reached when it answered the last page: older history
  // loaded since then may hold rows past the end of the list.
  pageCovered: null,
  paging: false,
  summary: null,
  sumId: "",
  sel: null,
  fresh: new Set(),
  unseen: 0,
  drag: null,
  searchTimer: 0,
};

const $ = (id) => document.getElementById(id);

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

// ---- time -----------------------------------------------------------------------------------

function parseTime(s) {
  return s ? new Date(s) : null;
}

function clock(d) {
  return d ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";
}

function full(d) {
  return d ? d.toLocaleString([], { dateStyle: "medium", timeStyle: "medium" }) : "";
}

function ago(d, now = Date.now()) {
  if (!d) return "";
  const s = Math.max(0, Math.round((now - d.getTime()) / 1000));
  if (s < 60) return `${s} s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} h ${m % 60} min ago`;
  return `${Math.floor(h / 24)} days ago`;
}

function dayLabel(d) {
  const today = new Date();
  const start = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((start(today) - start(d)) / 86400000);
  const date = d.toLocaleDateString([], { weekday: "short", day: "numeric", month: "short" });
  if (diff === 0) return `Today · ${date}`;
  if (diff === 1) return `Yesterday · ${date}`;
  return date;
}

// Decimal units, as Steam's Workshop pages count them.
function bytes(n) {
  if (n < 1000) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n;
  let i = -1;
  do {
    v /= 1000;
    i += 1;
  } while (v >= 1000 && i < units.length - 1);
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

// ---- capability keys --------------------------------------------------------------------------

// "network|System.Net.Http.HttpClient" -> class "network", detail "System.Net.Http.HttpClient";
// file classes carry a description and a file name: "script-file|.ps1 file|build.ps1".
function splitKey(k) {
  const parts = String(k).split("|");
  return { cls: parts[0], detail: parts.slice(1).join(" · ") };
}

function keyChip(k, tone, prefix) {
  const li = el("li", `chip chip-${tone}`);
  if (prefix) li.append(el("span", "chip-tag", prefix));
  const { cls, detail } = splitKey(k);
  li.append(el("span", "chip-cls", className(cls).toLowerCase()));
  if (detail) li.append(el("code", "chip-detail", detail));
  li.title = k;
  return li;
}

// A letter: the game's envelope, drawn here, in the level's letter colour.
const SVG = "http://www.w3.org/2000/svg";
function envelope(cls) {
  const wrap = el("span", cls);
  wrap.setAttribute("aria-hidden", "true");
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 16 12");
  const box = document.createElementNS(SVG, "rect");
  for (const [k, v] of [["x", "0.75"], ["y", "0.75"], ["width", "14.5"], ["height", "10.5"],
    ["fill", "currentColor"], ["fill-opacity", "0.2"], ["stroke", "currentColor"], ["stroke-width", "1.5"]]) box.setAttribute(k, v);
  const flap = document.createElementNS(SVG, "path");
  for (const [k, v] of [["d", "M1.2 1.4 8 6.6l6.8-5.2"], ["fill", "none"], ["stroke", "currentColor"],
    ["stroke-width", "1.5"], ["stroke-linejoin", "round"]]) flap.setAttribute(k, v);
  svg.append(box, flap);
  wrap.append(svg);
  return wrap;
}

function workshopUrl(e) {
  return `https://steamcommunity.com/sharedfiles/filedetails/?id=${encodeURIComponent(e.workshop_id)}`;
}

function className(cls) {
  if (CLASS_NAME[cls]) return CLASS_NAME[cls];
  const words = String(cls).replace(/-/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

// "gained process calls, shell strings and 2 new assemblies": the window's one plain sentence.
function listWords(items) {
  if (items.length < 2) return items.join("");
  return `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

// "It shares its package ID and namespaces with Some Mod (123)": a repost event as a sentence.
function sharedSentence(keys) {
  const what = new Set();
  const others = new Set();
  for (const k of keys) {
    const [cls, , other] = String(k).split("|");
    what.add(cls === "package" ? "its package ID" : "namespaces");
    if (other) others.add(other);
  }
  return `It shares ${listWords([...what])} with ${listWords([...others])}, another author's older mod.`;
}

function summary(e) {
  const alerts = new Set();
  const gains = new Set();
  let assemblies = 0;
  let firstCode = false;
  let shared = null;
  for (const [kind, keys] of e.events) {
    if (kind === "new-assembly") assemblies += keys.length;
    else if (kind === "first-code") firstCode = true;
    else if (kind === "repost") { shared = sharedSentence(keys); continue; }
    for (const k of kind === "new-assembly" ? [] : keys) {
      (kind === "alert" ? alerts : gains).add(className(splitKey(k).cls).toLowerCase());
    }
  }
  const more = [...gains].filter((g) => !alerts.has(g));
  if (assemblies) more.push(`${assemblies} new assembl${assemblies === 1 ? "y" : "ies"}`);
  if (firstCode) more.push("its first code");
  const tail = shared ? ` ${shared}` : "";
  const who = e.prev ? "This version" : e.new_item ? "This newly published mod" : "This first version seen";
  if (!alerts.size && !more.length) return shared ? `${who} has no alert or review finding. ${shared}` : null;
  const verb = e.prev ? "gained" : "carries";
  const flagged = `${alerts.size === 1 ? "an alert" : "alerts"} for ${listWords([...alerts])}`;
  if (!alerts.size) return `${who} ${verb} ${listWords(more)}.${tail}`;
  return `${who} ${verb} ${flagged}${more.length ? `, plus ${listWords(more)}` : ""}.${tail}`;
}

// ---- the window -------------------------------------------------------------------------------

function spanSeconds(id) {
  const m = /^(\d+)([mhd])$/.exec(id || "");
  return m && Number(m[1]) ? Number(m[1]) * { m: 60, h: 3600, d: 86400 }[m[2]] : null;
}

// A length of time as a range id: 86400 -> "24h", 7 days -> "7d".
function spanId(seconds) {
  if (seconds % 86400 === 0 && seconds >= 7 * 86400) return `${seconds / 86400}d`;
  if (seconds % 3600 === 0) return `${seconds / 3600}h`;
  return `${Math.max(1, Math.round(seconds / 60))}m`;
}

// The window in epoch seconds. A live one ends at the next whole minute, so the counts the server
// keeps for it stay the same for a minute and any number of tabs share them.
function resolve(win = state.win) {
  const now = Math.ceil(Date.now() / 60000) * 60;
  if (win.range === "all") return { from: 0, to: now, live: true };
  if (win.range) return { from: now - spanSeconds(win.range), to: now, live: true };
  if (win.to == null) return { from: win.from, to: now, live: true };
  return { from: win.from, to: win.to, live: false };
}

function stamp(sec, withYear = false) {
  const d = new Date(sec * 1000);
  const o = { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" };
  if (withYear || d.getFullYear() !== new Date().getFullYear()) o.year = "numeric";
  return d.toLocaleString([], o);
}

function windowName(win = state.win) {
  if (win.range) {
    const preset = RANGES.find((r) => r.id === win.range);
    if (preset) return preset.name;
    const s = spanSeconds(win.range);
    if (s % 86400 === 0) return `Last ${s / 86400} days`;
    if (s % 3600 === 0) return `Last ${s / 3600} hours`;
    return `Last ${s / 60} minutes`;
  }
  if (win.to == null) return `Since ${stamp(win.from)}`;
  return `${stamp(win.from)} – ${stamp(win.to)}`;
}

function isoMinute(sec) {
  return `${new Date(sec * 1000).toISOString().slice(0, 16)}Z`;
}

function parseIso(s) {
  const t = Date.parse(s || "");
  return Number.isFinite(t) ? Math.floor(t / 1000) : null;
}

// The address keeps the window, tab and search, so a reload or a shared link shows the same view.
function readUrl() {
  const p = new URLSearchParams(location.search);
  const from = parseIso(p.get("from"));
  const to = parseIso(p.get("to"));
  const range = p.get("range");
  if (from != null && (to == null || to > from)) state.win = { from, to };
  else if (range === "all" || spanSeconds(range)) state.win = { range };
  const tab = p.get("tab");
  if (TABS.some((t) => t.id === tab)) state.tab = tab;
  state.q = (p.get("q") || "").slice(0, 200);
  $("search").value = state.q;
}

function writeUrl() {
  const p = new URLSearchParams();
  const w = state.win;
  if (w.range) {
    if (w.range !== DEFAULT_RANGE) p.set("range", w.range);
  } else {
    p.set("from", isoMinute(w.from));
    if (w.to != null) p.set("to", isoMinute(w.to));
  }
  if (state.tab !== "all") p.set("tab", state.tab);
  if (state.q.trim()) p.set("q", state.q.trim());
  const s = p.toString();
  history.replaceState(null, "", s ? `?${s}` : location.pathname);
}

function viewParams(extra = {}) {
  const w = resolve();
  // Bars of an hour or more start on the page's hours and days, by its offset from UTC today, so
  // across a daylight-saving change they are an hour off on the far side of it.
  const p = new URLSearchParams({
    from: String(w.from), to: String(w.to), live: w.live ? "1" : "0", tab: state.tab,
    tzo: String(-new Date().getTimezoneOffset()),
  });
  if (state.q.trim()) p.set("q", state.q.trim());
  for (const [k, v] of Object.entries(extra)) if (v != null) p.set(k, String(v));
  return p;
}

function setWindow(win) {
  state.win = win;
  $("custom").hidden = true;
  $("custom-toggle").setAttribute("aria-expanded", "false");
  load();
}

// Back or forward by the window's own length. A step forward that ends within one bar of now
// makes the window live again: the live window the steps back started from, or else the last
// stretch of the same length. A fixed window keeps that live window as `origin`.
function step(dir) {
  const w = resolve();
  const len = w.to - w.from;
  const origin = state.win.origin || (w.live ? state.win : null);
  if (dir < 0) return setWindow({ from: w.from - len, to: w.from, origin });
  const slot = state.summary ? state.summary.slot : 300;
  if (w.to + len >= Date.now() / 1000 - slot) return setWindow(origin || { range: spanId(len) });
  return setWindow({ from: w.to, to: w.to + len, origin });
}

// ---- data -------------------------------------------------------------------------------------

// The server's order: newest scan first, then newest upload, then key.
function cmp(a, b) {
  if (a.t !== b.t) return b.t - a.t;
  if (a.u !== b.u) return b.u - a.u;
  return a.key < b.key ? -1 : a.key > b.key ? 1 : 0;
}

function sorted() {
  return [...state.rows.values()].sort(cmp);
}

// True once every row of the view is loaded.
function atEnd() {
  return !state.more && !state.waiting;
}

async function getJson(url) {
  const r = await fetch(url, { cache: "no-store", signal: AbortSignal.timeout(ASK_TIMEOUT_MS) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

// The first page of the view, with its counts. Every change of window, tab or search starts here.
async function load() {
  const gen = ++state.gen;
  clearTimeout(state.searchTimer);
  state.q = $("search").value.slice(0, 200);
  state.ready = false;
  state.paging = true;
  writeUrl();
  renderRange();
  renderTabs();
  try {
    const data = await getJson(`/api/page?${viewParams({ limit: PAGE_ROWS })}`);
    if (gen !== state.gen) return;
    state.boot = data.status.boot;
    state.status = data.status;
    state.serverUp = true;
    state.rows = new Map(data.rows.map((e) => [e.key, e]));
    state.last = data.rows.length ? data.rows[data.rows.length - 1] : null;
    state.cursor = data.cursor;
    state.more = data.more;
    state.waiting = data.waiting;
    state.pageCovered = data.covered;
    state.seq = data.seq;
    state.fresh.clear();
    state.ready = true;
    state.paging = false;
    applySummary(data.summary);
    render([], { top: true });
    fill();
  } catch (err) {
    if (gen !== state.gen) return;
    state.serverUp = false;
    state.paging = false;
    setTimeout(() => { if (gen === state.gen && !state.ready) load(); }, ASK_MS);
  } finally {
    renderStatus();
  }
}

// The next page of the view. Rows already held (an arrival, say) are replaced, not doubled.
async function loadMore(limit = PAGE_ROWS) {
  if (!state.ready || state.paging || (!state.more && !state.waiting)) return false;
  const gen = state.gen;
  state.paging = true;
  renderMore();
  try {
    const data = await getJson(`/api/page?${viewParams({ limit, cursor: state.cursor })}`);
    if (gen !== state.gen) return false;
    for (const e of data.rows) state.rows.set(e.key, e);
    if (data.rows.length) state.last = data.rows[data.rows.length - 1];
    state.cursor = data.cursor;
    state.more = data.more;
    state.waiting = data.waiting;
    state.pageCovered = data.covered;
    state.paging = false;
    if (data.rows.length) render([]);
    else renderMore();
    return data.rows.length > 0;
  } catch (err) {
    if (gen === state.gen) state.serverUp = false;
    return false;
  } finally {
    if (gen === state.gen) {
      state.paging = false;
      renderMore();
    }
  }
}

// Load pages until the list reaches past the bottom of the screen, or the view runs out.
async function fill() {
  for (let i = 0; i < 20 && state.more && !state.paging; i++) {
    const more = $("more");
    if (!more || more.getBoundingClientRect().top > window.innerHeight + PREFETCH_PX) return;
    if (!(await loadMore())) return;
  }
}

function askSoon(ms) {
  clearTimeout(state.askTimer);
  state.askTimer = setTimeout(ask, ms);
}

// What changed in the view since the last answer, and its counts when they changed.
async function ask() {
  if (state.asking) return;
  state.asking = true;
  const gen = state.gen;
  try {
    if (!state.ready) return;
    // Changes to rows past the end of the list come with their page, so the server leaves them out.
    const sent = state.cursor;
    const upto = atEnd() ? null : sent || "top";
    const data = await getJson(`/api/feed?${viewParams({ after: state.seq, have: state.sumId, upto })}`);
    if (state.boot && data.status.boot !== state.boot) {
      // The server restarted: its sequence numbers started again, so start again with it. Its rows
      // are a reload, not news.
      state.boot = data.status.boot;
      state.status = data.status;
      state.sumId = "";
      load();
      return;
    }
    state.boot = data.status.boot;
    state.status = data.status;
    state.serverUp = true;
    if (gen !== state.gen || !state.ready) return;
    const arrived = applyChanges(data.changed, data.gone);
    // A page loaded while this was asked may hold rows changed before this answer and past the end
    // it was asked for; ask again from the same point so their changes come too.
    if (state.cursor === sent) state.seq = data.seq;
    if (data.summary) applySummary(data.summary);
    if (arrived) {
      for (const k of arrived) state.fresh.add(k);
      if (arrived.length && document.hidden) state.unseen += arrived.length;
      render(arrived);
      if (arrived.length) setTimeout(() => { for (const k of arrived) state.fresh.delete(k); }, 6000);
    }
    // Rows past the end of the list may be there now: older history loaded since its last page,
    // or the rows the window counts while the list is still empty (an arrival, say).
    const counted = state.summary ? state.summary.tabs[state.tab] : 0;
    if (state.waiting && !state.paging
      && (data.status.covered !== state.pageCovered || (!state.rows.size && counted > 0))) {
      loadMore().then(fill);
    }
  } catch (err) {
    state.serverUp = false;
  } finally {
    state.asking = false;
    state.askedAt = Date.now();
    askSoon(ASK_MS);
    renderStatus();
  }
}

// Folds the server's changes into the loaded rows. A changed row is taken when it is loaded
// already, or the list is whole, or it sorts above the list's last row; one further down arrives
// with its page. Returns the keys of rows new above the top of the list, or null when nothing
// loaded changed.
function applyChanges(changed, gone) {
  let touched = false;
  for (const k of gone) touched = state.rows.delete(k) || touched;
  const top = sorted()[0] || null;
  const arrived = [];
  for (const e of changed) {
    const had = state.rows.has(e.key);
    if (!had && !atEnd() && !(state.last && cmp(e, state.last) < 0)) continue;
    if (!had && (!top || cmp(e, top) < 0)) arrived.push(e.key);
    state.rows.set(e.key, e);
    touched = true;
  }
  return touched ? arrived : null;
}

function applySummary(s) {
  if (!s) return;
  state.summary = s;
  state.sumId = s.id;
  renderTabs();
  renderHist();
  renderNote();
  renderReadout();
  renderLetters();
  updateTitle();
}

// The page's own copy of the server's search, for a row it already holds.
function matches(e, q) {
  if (!q) return true;
  const hay = [e.title, e.name, e.package_id, e.author, e.creator_name, String(e.workshop_id), e.hcontent,
    ...e.capabilities.map((c) => c[0]), ...e.assemblies].map((x) => x || "").join("\n").toLowerCase();
  return q.split(/\s+/).every((w) => hay.includes(w));
}

// ---- rendering: the window, its counts and histogram ---------------------------------------------

function renderRange() {
  const presets = $("presets");
  presets.replaceChildren();
  for (const r of RANGES) {
    const b = el("button", null, r.label);
    b.type = "button";
    b.title = r.name;
    b.setAttribute("aria-pressed", String(state.win.range === r.id));
    b.addEventListener("click", () => setWindow({ range: r.id }));
    presets.append(b);
  }
  const w = resolve();
  $("range-name").textContent = windowName();
  $("live").hidden = !w.live;
  // All time has nowhere to step; a live window has no later one.
  $("back").disabled = state.win.range === "all";
  $("fwd").disabled = w.live;
}

function renderTabs() {
  const nav = $("filters");
  nav.replaceChildren();
  const counts = state.ready && state.summary ? state.summary.tabs : null;
  for (const t of TABS) {
    const b = el("button", "tab");
    b.type = "button";
    b.setAttribute("aria-pressed", String(state.tab === t.id));
    const n = counts ? counts[t.id] : null;
    if (t.id === "alert" && n) b.classList.add("tab-alert");
    b.append(el("span", null, t.label), el("span", "tab-n", n == null ? "–" : n.toLocaleString()));
    b.addEventListener("click", () => {
      if (state.tab === t.id) return;
      state.tab = t.id;
      load();
    });
    nav.append(b);
  }
}

// A bin's time as the histogram labels it: the clock for bins within a day, the date for days.
function binLabel(t, slot, withDay) {
  const d = new Date(t * 1000);
  if (slot >= 86400) return d.toLocaleDateString([], { day: "numeric", month: "short" });
  const clockText = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return withDay ? `${d.toLocaleDateString([], { day: "numeric", month: "short" })} ${clockText}` : clockText;
}

function binTotal(b) {
  return STACK.reduce((n, s) => n + b[s.id], 0);
}

function renderHist() {
  const s = state.summary;
  const hist = $("hist");
  const axis = $("hist-axis");
  hist.replaceChildren();
  axis.replaceChildren();
  if (!s) return;
  const max = Math.max(1, ...s.bins.map(binTotal));
  const span = s.to - s.bins[0].t;
  const withDay = s.slot < 86400 && span > 86400;
  s.bins.forEach((b, i) => {
    const total = binTotal(b);
    const bar = el("div", "bar");
    bar.dataset.i = String(i);
    const col = el("div", "col");
    col.style.height = `${(total / max) * 100}%`;
    for (const part of STACK) {
      if (!b[part.id]) continue;
      const seg = el("div", `seg seg-${part.id}`);
      seg.style.height = `${(b[part.id] / total) * 100}%`;
      col.append(seg);
    }
    bar.append(col);
    const end = Math.min(b.t + s.slot, s.to);
    const parts = STACK.filter((p) => b[p.id]).reverse().map((p) => `${b[p.id]} ${p.label.toLowerCase()}`);
    bar.title = `${binLabel(b.t, s.slot, true)} – ${binLabel(end, s.slot, false)}: ` +
      `${total} version${total === 1 ? "" : "s"}${parts.length ? ` (${parts.join(", ")})` : ""}. ` +
      "Click or drag across bars to zoom in.";
    hist.append(bar);
  });
  hist.setAttribute("aria-label", `${s.versions.toLocaleString()} versions over ${windowName()}, ` +
    `in ${s.bins.length} bars of ${s.slot >= 86400 ? `${s.slot / 86400} day` : s.slot >= 3600 ? `${s.slot / 3600} h` : `${s.slot / 60} min`}`);
  const first = el("span", null, binLabel(s.bins[0].t, s.slot, withDay));
  const last = el("span", null, s.live ? "now" : binLabel(s.to, s.slot, withDay));
  axis.append(first, last);
}

function renderNote() {
  const s = state.summary;
  const note = $("range-note");
  note.replaceChildren();
  if (!s) return;
  const n = (v) => v.toLocaleString();
  // The totals are the tab's, like the bars above them.
  note.append(el("span", "strong", `${n(s.versions)} version${s.versions === 1 ? "" : "s"}`),
    ` of ${n(s.mods)} mod${s.mods === 1 ? "" : "s"}`);
  const tab = TABS.find((t) => t.id === s.tab);
  if (tab && tab.id !== "all") note.append(` in ${tab.label}`);
  if (state.q.trim()) note.append(" matching the search");
  if (state.win.range === "all" && s.first_scan) note.append(` since rim-sentinel's first scan, ${stamp(s.first_scan, true)}`);
  if (s.partial) {
    note.append(el("span", "loading", s.covered
      ? ` Loading older history: counted back to ${stamp(s.covered)} so far.`
      : " Loading."));
  }
}

// The window's legend: what each colour in the histogram counts.
function renderLegend() {
  const ul = $("legend");
  ul.replaceChildren();
  for (const part of [...STACK].reverse()) {
    const li = el("li");
    li.append(el("span", `swatch seg-${part.id}`), part.label);
    ul.append(li);
  }
}

// Drag across bars (or click one) to make the bins picked the window. Ending on the last bar of a
// live window keeps it live.
function initHist() {
  const hist = $("hist");
  const barAt = (x, y) => document.elementFromPoint(x, y)?.closest(".bar");
  const mark = () => {
    const { a, b } = state.drag;
    for (const n of hist.children) {
      const i = Number(n.dataset.i);
      n.classList.toggle("pick", i >= Math.min(a, b) && i <= Math.max(a, b));
    }
  };
  hist.addEventListener("pointerdown", (ev) => {
    const bar = ev.target.closest(".bar");
    if (!bar || ev.button !== 0) return;
    ev.preventDefault();
    hist.setPointerCapture(ev.pointerId);
    state.drag = { a: Number(bar.dataset.i), b: Number(bar.dataset.i) };
    mark();
  });
  hist.addEventListener("pointermove", (ev) => {
    if (!state.drag) return;
    const bar = barAt(ev.clientX, ev.clientY);
    if (bar && hist.contains(bar)) {
      state.drag.b = Number(bar.dataset.i);
      mark();
    }
  });
  const end = (ev) => {
    if (!state.drag) return;
    const { a, b } = state.drag;
    state.drag = null;
    for (const n of hist.children) n.classList.remove("pick");
    if (ev.type === "pointercancel" || !state.summary) return;
    const s = state.summary;
    const lo = Math.min(a, b);
    const hi = Math.max(a, b);
    const from = s.bins[lo].t;
    const to = s.bins[hi].t + s.slot;
    setWindow(s.live && hi === s.bins.length - 1 ? { from, to: null } : { from, to });
  };
  hist.addEventListener("pointerup", end);
  hist.addEventListener("pointercancel", end);
}

function initRange() {
  $("back").addEventListener("click", () => step(-1));
  $("fwd").addEventListener("click", () => step(1));
  const form = $("custom");
  const toggle = $("custom-toggle");
  toggle.addEventListener("click", () => {
    const open = form.hidden;
    form.hidden = !open;
    toggle.setAttribute("aria-expanded", String(open));
    if (!open) return;
    const w = resolve();
    $("custom-from").value = localInput(w.from || (state.summary && state.summary.start) || w.to - 86400);
    $("custom-to").value = w.live ? "" : localInput(w.to);
    $("custom-error").textContent = "";
    $("custom-from").focus();
  });
  for (const id of ["custom-from", "custom-to"]) {
    $(id).addEventListener("input", () => { $("custom-error").textContent = ""; });
  }
  $("custom-cancel").addEventListener("click", () => {
    form.hidden = true;
    toggle.setAttribute("aria-expanded", "false");
  });
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const from = fromLocalInput($("custom-from").value);
    const to = fromLocalInput($("custom-to").value);
    const error = $("custom-error");
    if (from == null || Number.isNaN(from)) {
      error.textContent = "Enter when the window starts.";
      return;
    }
    if (Number.isNaN(to)) {
      error.textContent = "Enter a valid end, or leave it empty for now.";
      return;
    }
    if (to != null && to <= from) {
      error.textContent = "The end must come after the start.";
      return;
    }
    setWindow({ from, to });
  });
}

function localInput(sec) {
  const d = new Date(sec * 1000);
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

// A datetime-local value as epoch seconds: null when empty, NaN when unreadable.
function fromLocalInput(v) {
  if (!v) return null;
  const t = new Date(v).getTime();
  return Number.isFinite(t) ? Math.floor(t / 1000) : NaN;
}

// ---- rendering: the list --------------------------------------------------------------------------

// A new window, tab or search starts at the top of its list; an arrival keeps the row you were
// reading where it was.
function render(arrived, { top = false } = {}) {
  const shown = sorted();
  const feed = $("feed");
  const anchor = !top && window.scrollY > 120 ? firstVisible() : null;
  const before = anchor ? anchor.node.getBoundingClientRect().top : 0;

  const frag = document.createDocumentFragment();
  let day = null;
  for (const e of shown) {
    const d = parseTime(e.scanned_at);
    const label = d ? dayLabel(d) : "Undated";
    if (label !== day) {
      day = label;
      frag.append(el("h2", "day", label));
    }
    frag.append(row(e));
  }
  if (!shown.length) frag.append(empty());
  frag.append(moreBox());
  feed.replaceChildren(frag);
  feed.setAttribute("aria-busy", String(!state.ready || state.paging));
  watchMore();

  if (top) {
    window.scrollTo(0, 0);
    clearJump();
  } else if (anchor) {
    const again = feed.querySelector(`[data-key="${CSS.escape(anchor.key)}"]`);
    if (again) window.scrollBy(0, again.getBoundingClientRect().top - before);
  }
  updateJump(window.scrollY > 120 ? arrived.length : 0);
}

function firstVisible() {
  for (const n of document.querySelectorAll(".row")) {
    const r = n.getBoundingClientRect();
    if (r.bottom > 140) return { node: n, key: n.dataset.key };
  }
  return null;
}

// True when the server reads the scanner's state file rather than Supabase.
function isLocal() {
  return Boolean(state.status && state.status.source === "local");
}

function empty() {
  const box = el("div", "empty");
  const s = state.summary;
  let text;
  if (!state.ready) text = "Loading.";
  else if (state.waiting) text = "Loading the history this window covers.";
  else if (s && s.tabs.all === 0 && !state.q.trim()) {
    const none = state.status && state.status.versions === 0;
    text = !none ? "No version was scanned in this window."
      : isLocal() ? "No finished scans in the state file yet. Rows appear here as rim-sentinel scans versions."
        : "Nothing in the mods schema yet. Rows appear here as rim-sentinel syncs them.";
  } else text = "No version in this window matches this filter.";
  box.append(el("p", null, text));
  return box;
}

// The foot of the list: where the next page loads, or why there is none.
function moreBox() {
  const box = el("div", "more");
  box.id = "more";
  if (!state.ready || !state.rows.size) return box;
  if (state.more) {
    const b = el("button", "btn", state.paging ? "Loading…" : "Load older");
    b.type = "button";
    b.addEventListener("click", () => loadMore().then(fill));
    box.append(b);
  } else if (state.waiting) {
    box.append(el("p", null, "Loading older history…"));
  } else {
    const s = state.summary;
    const start = state.win.range === "all" && s && s.first_scan
      ? `Start of history: rim-sentinel's first scan, ${stamp(s.first_scan, true)}.`
      : `Start of this window, ${stamp(resolve().from)}.`;
    box.append(el("p", null, start));
  }
  return box;
}

function renderMore() {
  const old = $("more");
  if (!old) return;
  old.replaceWith(moreBox());
  watchMore();
  $("feed").setAttribute("aria-busy", String(!state.ready || state.paging));
}

// The next page loads before the reader reaches the end of the list.
let moreWatch = null;
function watchMore() {
  if (!moreWatch) {
    moreWatch = new IntersectionObserver((seen) => {
      if (seen.some((s) => s.isIntersecting)) fill();
    }, { rootMargin: `0px 0px ${PREFETCH_PX}px 0px` });
  }
  moreWatch.disconnect();
  const more = $("more");
  if (more) moreWatch.observe(more);
}


function row(e) {
  const art = el("article", `row lvl-${e.level}`);
  art.dataset.key = e.key;
  if (state.fresh.has(e.key)) art.classList.add("fresh");
  if (state.sel === e.key) art.classList.add("sel");
  const scanned = parseTime(e.scanned_at);

  const when = el("div", "when");
  const t = el("time", null, clock(scanned));
  t.append(el("span", "date", scanned ? scanned.toLocaleDateString([], { day: "numeric", month: "short" }) : ""));
  t.dateTime = e.scanned_at || "";
  t.title = `Scanned ${full(scanned)}`;
  when.append(t);

  const main = el("div", "main");
  const line = el("div", "line1");
  const a = el("a", "title", e.title || e.name || `Item ${e.workshop_id}`);
  a.href = workshopUrl(e);
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  line.append(a);
  if (e.package_id) line.append(el("code", "pkg", e.package_id));
  main.append(line);
  main.append(meta(e));

  const ev = gainedChips(e);
  if (ev.children.length) main.append(ev);

  const btn = el("button", "btn", "Details");
  btn.type = "button";
  btn.setAttribute("aria-haspopup", "dialog");
  btn.addEventListener("click", () => openWindow(e));

  art.append(envelope("ico"), when, levelWords("div", e), main, btn);
  return art;
}

// Whether the mod was met before this version, apart from its level: "new" for the first version
// of a mod Steam published at most 7 days before it, "first" for the first version seen of an
// older mod, null for any later version.
function seen(e) {
  if (e.new_item) return "new";
  return e.prev ? null : "first";
}

// The level word, with the seen state under it when the level is an alert or a gain.
function levelWords(tag, e) {
  const box = el(tag, "lvl", LEVELS[e.level]?.label ?? e.level);
  const s = seen(e);
  if (s && s !== e.level) box.append(el("span", "seen", LEVELS[s].label));
  return box;
}

function meta(e) {
  const m = el("div", "meta");
  const bits = [];
  if (e.supported_versions.length) bits.push(e.supported_versions.join(" "));
  if (e.size != null) bits.push(bytes(e.size));
  if (e.files != null) bits.push(`${e.files} files, ${e.code_files ?? 0} code`);
  if (e.assemblies.length) bits.push(`${e.assemblies.length} assembl${e.assemblies.length === 1 ? "y" : "ies"}`);
  if (!e.events.length && e.capabilities.length) {
    bits.push(`${e.capabilities.length} capability key${e.capabilities.length === 1 ? "" : "s"}, no alert`);
  }
  const up = parseTime(e.uploaded_at);
  if (up) bits.push(`uploaded ${clock(up)}`);
  // "by" is the Steam account that uploaded the mod, which only that account can produce; About.xml's
  // author is text anyone can copy, so it follows only when it names someone else, as a fork or a
  // continuation's does. Until the account's name is read, "by" falls back to About.xml.
  const by = e.creator_name || e.author;
  if (by) {
    m.append("by ", el("span", "by", by));
    if (aboutDiffers(e)) m.append(" · About.xml: ", el("span", "by", e.author));
    if (bits.length) m.append(" · ");
  }
  m.append(bits.join(" · "));
  return m;
}

function gainedChips(e) {
  const ev = el("ul", "chips");
  for (const [kind, keys] of e.events) {
    const tone = kind === "alert" ? "alert" : "gain";
    if (!keys.length) {
      const li = el("li", `chip chip-${tone}`);
      li.append(el("span", "chip-tag", EVENT_LABEL[kind] || kind));
      ev.append(li);
    }
    for (const k of keys) {
      if (kind === "new-assembly") {
        const li = el("li", `chip chip-${tone}`);
        li.append(el("span", "chip-tag", EVENT_LABEL[kind]), el("code", "chip-detail", k));
        ev.append(li);
      } else {
        ev.append(keyChip(k, tone, EVENT_LABEL[kind] || kind));
      }
    }
  }
  return ev;
}

// ---- the window a version opens in ------------------------------------------------------------

function select(key) {
  for (const n of document.querySelectorAll(".row.sel")) n.classList.remove("sel");
  state.sel = key;
  if (key) document.querySelector(`.row[data-key="${CSS.escape(key)}"]`)?.classList.add("sel");
}

function openWindow(e) {
  const win = $("win");
  select(e.key);
  const head = el("div", `win-head lvl-${e.level}`);
  const h = el("h2", null, e.title || e.name || `Item ${e.workshop_id}`);
  h.id = "win-title";
  head.append(h, levelWords("span", e));
  if (e.package_id) head.append(el("code", "pkg", e.package_id));

  const body = el("div", "win-body");
  const said = summary(e);
  if (said) body.append(el("p", "summary", said));
  body.append(meta(e));
  if (e.events.length) {
    const sec = el("section");
    const heading = e.prev ? "Gained since the previous version"
      : e.new_item ? "Found in a newly published mod" : "Alerts in the first version seen";
    sec.append(el("h3", null, heading));
    const ul = gainedChips(e);
    ul.classList.add("chips-col");
    sec.append(ul);
    body.append(sec);
  }
  body.append(details(e));

  const foot = el("div", "win-foot");
  const link = el("a", "btn", "Open on Workshop");
  link.href = workshopUrl(e);
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  const jump = el("button", "btn", "Jump to row");
  jump.type = "button";
  jump.addEventListener("click", () => {
    win.close();
    showRow(e);
  });
  const close = el("button", "btn", "Close");
  close.type = "button";
  close.addEventListener("click", () => win.close());
  const x = el("button", "win-x");
  x.type = "button";
  x.setAttribute("aria-label", "Close");
  x.append(cross());
  x.addEventListener("click", () => win.close());
  head.append(x);
  foot.append(link, jump, close);

  win.replaceChildren(head, body, foot);
  if (!win.open) win.showModal();
  close.focus();
}

// About.xml names someone other than the Steam account that uploaded the mod.
function aboutDiffers(e) {
  return Boolean(e.creator_name && e.author
    && e.author.trim().toLowerCase() !== e.creator_name.trim().toLowerCase());
}

// The uploader's Steam name as a link to the account's profile, which its id gives whatever the
// account's custom address is.
function uploader(e) {
  const span = el("span");
  if (e.creator_name) {
    const a = el("a", null, e.creator_name);
    a.href = `https://steamcommunity.com/profiles/${e.creator}`;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    span.append(a, ` (Steam account ${e.creator})`);
  } else {
    span.append(`Steam account ${e.creator} (name not read yet)`);
  }
  return span;
}

function details(e) {
  const box = el("div", "details");
  const dl = el("dl", "facts");
  const add = (k, v) => {
    if (v == null || v === "") return;
    dl.append(el("dt", null, k));
    const dd = el("dd");
    if (v instanceof Node) dd.append(v);
    else dd.textContent = v;
    dl.append(dd);
  };

  const prev = e.prev
    ? `${e.prev.hcontent}, uploaded ${full(parseTime(e.prev.uploaded_at))}`
    : e.new_item
      ? "none: Steam published this mod at most 7 days before this upload, so its review findings count as well as its alerts"
      : "none in the database: this is the first version seen, so only alerts count";
  if (e.creator && /^\d+$/.test(e.creator)) add("Uploaded by", uploader(e));
  if (e.creator_previous.length) add("Steam names before", e.creator_previous.join(", "));
  add("About.xml author", e.author ? (aboutDiffers(e) ? `${e.author}: not the uploader` : e.author) : null);
  add("Compared with", prev);
  add("Scan", `${e.scan === "carried" ? "carried over (no code file changed)" : "scanned"} under rules ${e.rules}, ${full(parseTime(e.scanned_at))}`);
  add("Version", `${e.hcontent}, uploaded ${full(parseTime(e.uploaded_at))}`);
  add("Workshop id", String(e.workshop_id));
  if (e.size != null) add("Size", `${bytes(e.size)} (${e.size.toLocaleString()} bytes)`);
  if (e.name && e.name !== e.title) add("About name", e.name);
  if (e.dependencies.length) add("Depends on", e.dependencies.join(", "));
  if (e.url) add("About url", e.url);
  if (e.about_parse && e.about_parse !== "ok") add("About.xml", e.about_parse);
  if (e.assemblies.length) add("Assemblies", e.assemblies.join(", "));
  box.append(dl);

  const caps = el("section", "caps");
  caps.append(el("h3", null, `Capabilities (${e.capabilities.length})`));
  if (e.capabilities.length) {
    const ul = el("ul", "chips chips-col");
    for (const [k, tier] of e.capabilities) ul.append(keyChip(k, `plain tier-${tier}`, tier));
    caps.append(ul);
  } else {
    caps.append(el("p", "muted", "No capability keys."));
  }
  box.append(caps);

  if (e.dropped.length) {
    const sec = el("section", "caps");
    sec.append(el("h3", null, `Dropped since the last version (${e.dropped.length})`));
    const ul = el("ul", "chips chips-col");
    for (const k of e.dropped) ul.append(keyChip(k, "plain dropped"));
    sec.append(ul);
    box.append(sec);
  }
  const wrap = el("div");
  wrap.append(box);
  return wrap;
}

// ---- the rail: alert readout and letters -------------------------------------------------------

// One line per capability class an alert or gain named in the window, counting versions, alerts
// first. The server counts the whole window, apart from the search.
function renderReadout() {
  const lines = state.summary ? state.summary.readout : [];
  const ul = $("readout");
  ul.replaceChildren();
  const box = ul.parentElement;
  box.querySelector("p")?.remove();
  if (!lines.length) {
    box.append(el("p", null, state.summary ? "No version in this window gained an alert." : "Loading."));
    return;
  }
  for (const { tone, cls, n } of lines) {
    const b = el("button", `alert-line ${tone}`);
    b.type = "button";
    b.append(el("span", null, tone === "alert" ? className(cls) : `Gained: ${className(cls).toLowerCase()}`),
      el("span", "n", String(n)));
    b.title = `Show the ${n} version${n === 1 ? "" : "s"} that ${tone === "alert" ? "carry an alert for" : "gained"} ${cls}`;
    b.addEventListener("click", () => {
      state.tab = tone === "alert" ? "alert" : "gain";
      state.q = cls;
      $("search").value = cls;
      load();
    });
    const li = el("li");
    li.append(b);
    ul.append(li);
  }
}

// The window's newest alerts and gains as the game's letter stack: newest at the foot.
function renderLetters() {
  const list = $("letters");
  const picked = state.summary ? [...state.summary.letters].reverse() : [];
  list.replaceChildren();
  const box = list.parentElement;
  box.querySelector("p")?.remove();
  if (!picked.length) {
    box.append(el("p", null, "Alerts and gains arrive here as letters."));
    return;
  }
  for (const e of picked) {
    const b = el("button", `letter lvl-${e.level}`);
    b.type = "button";
    if (state.fresh.has(e.key)) b.classList.add("fresh");
    const title = e.title || e.name || `Item ${e.workshop_id}`;
    const s = seen(e);
    const label = s ? `${LEVELS[e.level].label}, ${LEVELS[s].label}` : LEVELS[e.level].label;
    b.append(envelope("env"), el("span", null, `${label}: ${title}`));
    b.title = `${label}: ${title}, scanned ${full(parseTime(e.scanned_at))}`;
    b.setAttribute("aria-haspopup", "dialog");
    b.addEventListener("click", () => openLetter(e));
    const li = el("li");
    li.append(b);
    list.append(li);
  }
}

function cross() {
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 12 12");
  svg.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(SVG, "path");
  for (const [k, v] of [["d", "M2 2l8 8M10 2l-8 8"], ["stroke", "currentColor"], ["stroke-width", "1.6"],
    ["stroke-linecap", "square"]]) p.setAttribute(k, v);
  svg.append(p);
  return svg;
}

// Brings a version's row into view: clears a tab or search that hides it, loads pages down to it,
// and marks it for a moment.
async function showRow(e) {
  const tab = TABS.find((t) => t.id === state.tab);
  if (!tab.has(e) || !matches(e, state.q.trim().toLowerCase())) {
    state.tab = "all";
    state.q = "";
    $("search").value = "";
    await load();
  }
  for (let i = 0; i < 40 && !state.rows.has(e.key) && state.more; i++) {
    if (!(await loadMore(200))) break;
  }
  const n = document.querySelector(`.row[data-key="${CSS.escape(e.key)}"]`);
  if (!n) return;
  n.scrollIntoView({ block: "center" });
  n.classList.add("sel");
  setTimeout(() => n.classList.remove("sel"), 2500);
}

function openLetter(e) {
  document.querySelector(`.row[data-key="${CSS.escape(e.key)}"]`)?.scrollIntoView({ block: "center" });
  openWindow(e);
}

// ---- status -----------------------------------------------------------------------------------

function renderStatus() {
  const s = state.status;
  const now = Date.now();
  let tone = "ok";
  let text = "live";
  const banner = $("banner");
  banner.hidden = true;

  if (state.askedAt && now - state.askedAt > STALE_MS) {
    // The ask loop has stopped (a frozen, suspended or throttled tab), so the last answer is not
    // news. Start it again; this stays up only if that request cannot finish either.
    if (!state.asking) askSoon(0);
    tone = "bad";
    text = "page not updating";
    banner.hidden = false;
    banner.textContent = `This page has not asked the console server for updates since ${clock(new Date(state.askedAt))}. ` +
      "Reload it if this stays.";
  } else if (state.serverUp === false) {
    tone = "bad";
    text = "console server not answering";
    banner.hidden = false;
    banner.textContent = "The console server stopped answering. Rows below are what it had sent; they update again once it is back.";
  } else if (!s) {
    tone = "wait";
    text = "connecting";
  } else if (s.error) {
    tone = "bad";
    text = isLocal() ? "state file unreadable" : "Supabase not answering";
    banner.hidden = false;
    banner.textContent = `Last poll failed: ${s.error}.` +
      (s.last_ok_at ? ` Rows are as of ${clock(parseTime(s.last_ok_at))}.` : "");
  } else if (!s.last_ok_at) {
    tone = "wait";
    text = "loading";
  } else if (s.warning) {
    tone = "warn";
    text = "repost check off";
    banner.hidden = false;
    banner.textContent = `Rows are live, but the ${s.warning}.`;
  } else {
    const newest = parseTime(s.newest_scan);
    const mins = newest ? (now - newest.getTime()) / 60000 : Infinity;
    text = newest ? `latest scan ${ago(newest, now)}` : "no scans yet";
    if (mins >= QUIET_RED_MIN) tone = "bad";
    else if (mins >= QUIET_AMBER_MIN) tone = "warn";
  }
  $("state").dataset.tone = tone;
  $("state-text").textContent = text;

  const totals = $("totals");
  totals.replaceChildren();
  if (s && s.last_ok_at) {
    const n = (v) => (v == null ? "?" : v.toLocaleString());
    totals.append(
      el("span", null, `${n(s.items)} items`),
      el("span", null, `${n(s.versions)} versions`),
      el("span", "muted", `checked ${ago(parseTime(s.last_ok_at), now)}`),
    );
    const read = isLocal() ? "State file read" : "Supabase polled";
    totals.title = `All time, in the source. ${read} every ${s.interval} s; this page asks the console server every ${ASK_MS / 1000} s.`;
  }
}

function updateTitle() {
  const alerts = state.summary ? state.summary.alerts : 0;
  const parts = [];
  if (state.unseen) parts.push(`(${state.unseen})`);
  parts.push("Rim Sentinel");
  if (alerts) parts.push(`· ${alerts} alert${alerts === 1 ? "" : "s"}`);
  document.title = parts.join(" ");
}

function clearJump() {
  $("jump").dataset.n = "0";
  $("jump").hidden = true;
}

function updateJump(n) {
  const b = $("jump");
  const pending = Number(b.dataset.n || 0) + n;
  b.dataset.n = String(pending);
  b.hidden = pending === 0;
  b.textContent = `${pending} new · back to top`;
}

// ---- colour scheme ----------------------------------------------------------------------------

const THEME_KEY = "rim-sentinel-theme";
const THEMES = [["auto", "Auto"], ["light", "Light"], ["dark", "Dark"]];

function initTheme() {
  const box = $("theme");
  const root = document.documentElement;
  const sync = () => {
    const current = root.dataset.theme || "auto";
    for (const b of box.children) b.setAttribute("aria-pressed", String(b.dataset.theme === current));
  };
  for (const [id, label] of THEMES) {
    const b = el("button", null, label);
    b.type = "button";
    b.dataset.theme = id;
    b.title = id === "auto" ? "Follow the system's light or dark setting" : `Always ${id}`;
    b.addEventListener("click", () => {
      if (id === "auto") delete root.dataset.theme;
      else root.dataset.theme = id;
      try {
        if (id === "auto") localStorage.removeItem(THEME_KEY);
        else localStorage.setItem(THEME_KEY, id);
      } catch (err) {
        // Storage refused: the choice holds until the page reloads.
      }
      sync();
    });
    box.append(b);
  }
  sync();
}

// ---- wiring -----------------------------------------------------------------------------------

function init() {
  const root = document.documentElement.style;
  const top = $("top");
  const bar = $("board-bar");
  new ResizeObserver(() => {
    root.setProperty("--header-h", `${top.offsetHeight}px`);
    root.setProperty("--bar-h", `${bar.offsetHeight}px`);
  }).observe(top);
  new ResizeObserver(() => root.setProperty("--bar-h", `${bar.offsetHeight}px`)).observe(bar);
  $("win").addEventListener("close", () => select(null));
  // The search applies when the page loads it (load reads the box), never to an ask before that.
  $("search").addEventListener("input", () => {
    clearTimeout(state.searchTimer);
    state.searchTimer = setTimeout(load, SEARCH_MS);
  });
  initTheme();
  initRange();
  initHist();
  renderLegend();
  $("jump").addEventListener("click", () => {
    window.scrollTo({ top: 0, behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  });
  window.addEventListener("scroll", () => {
    if (window.scrollY < 40) clearJump();
  }, { passive: true });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      state.unseen = 0;
      updateTitle();
      askSoon(0); // a background tab asks rarely or not at all; catch up as soon as it is looked at
    }
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "/" && document.activeElement !== $("search") && !$("win").open
      && !(document.activeElement instanceof HTMLInputElement)) {
      ev.preventDefault();
      $("search").focus();
    }
  });
  // The header's relative times drift between answers that change nothing; redraw them alone.
  setInterval(renderStatus, 15000);
  readUrl();
  render([]);
  load();
  askSoon(ASK_MS);
}

init();
