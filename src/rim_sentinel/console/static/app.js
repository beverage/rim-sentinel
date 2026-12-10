// The feed page. Every string from a mod (title, About.xml fields, file names) is set as text,
// never parsed as markup: the mods this watches are the untrusted party.
"use strict";

const ASK_MS = 4000;
// A request with no answer by then counts as failed, so one stuck request cannot stop the page asking.
const ASK_TIMEOUT_MS = 10000;
// When the page has not finished a request for this long, its header says the page is not updating
// rather than ageing the last answer.
const STALE_MS = 30000;
const QUIET_AMBER_MIN = 30;
const QUIET_RED_MIN = 120;
const KEEP = 1500;

const LEVELS = {
  alert: { label: "Alert", tab: "Alerts" },
  gain: { label: "Gained", tab: "Gained" },
  new: { label: "New", tab: "New" },
  first: { label: "First seen", tab: "First seen" },
  quiet: { label: "No gain", tab: null },
  carried: { label: "Code unchanged", tab: null },
};
const TABS = [
  { id: "all", label: "All", has: () => true },
  { id: "alert", label: "Alerts", has: (e) => e.level === "alert" },
  { id: "gain", label: "Gained", has: (e) => e.level === "gain" },
  // New and First seen go by the seen state, so an alert or gained row is listed here as well.
  { id: "new", label: "New", has: (e) => seen(e) === "new" },
  { id: "first", label: "First seen", has: (e) => seen(e) === "first" },
  { id: "quiet", label: "Quiet", has: (e) => e.level === "quiet" || e.level === "carried" },
];
const LETTERS = 7;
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
  entries: new Map(),
  status: null,
  serverUp: null,
  asking: false,
  askedAt: 0,
  askTimer: 0,
  tab: "all",
  q: "",
  sel: null,
  fresh: new Set(),
  unseen: 0,
  loaded: false,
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

// ---- data -------------------------------------------------------------------------------------

function askSoon(ms) {
  clearTimeout(state.askTimer);
  state.askTimer = setTimeout(ask, ms);
}

async function ask() {
  if (state.asking) return;
  state.asking = true;
  let again = false;
  try {
    const r = await fetch(`/api/feed?after=${state.seq}`,
      { cache: "no-store", signal: AbortSignal.timeout(ASK_TIMEOUT_MS) });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const data = await r.json();
    if (state.boot && data.status.boot !== state.boot) {
      // The server restarted: its sequence numbers started again, so start again with it. Its rows
      // are a reload, not news, so none of them counts as arrived.
      state.entries.clear();
      state.fresh.clear();
      state.seq = 0;
      state.boot = data.status.boot;
      state.loaded = false;
      render([]);
      again = true;
      return;
    }
    state.boot = data.status.boot;
    state.serverUp = true;
    state.status = data.status;
    const arrived = [];
    for (const e of data.entries) {
      if (!state.entries.has(e.key) && state.loaded) arrived.push(e.key);
      state.entries.set(e.key, e);
    }
    state.seq = data.seq;
    if (state.entries.size > KEEP) trim();
    const first = !state.loaded && state.status.last_ok_at;
    if (data.entries.length || first) {
      state.loaded = state.loaded || Boolean(state.status.last_ok_at);
      for (const k of arrived) state.fresh.add(k);
      if (arrived.length && document.hidden) state.unseen += arrived.length;
      render(arrived);
      if (arrived.length) setTimeout(() => { for (const k of arrived) state.fresh.delete(k); }, 6000);
    }
  } catch (err) {
    state.serverUp = false;
  } finally {
    state.asking = false;
    state.askedAt = Date.now();
    askSoon(again ? 0 : ASK_MS);
    renderStatus();
  }
}

function trim() {
  const keep = sorted().slice(0, KEEP);
  const keys = new Set(keep.map((e) => e.key));
  for (const k of state.entries.keys()) if (!keys.has(k)) state.entries.delete(k);
}

function sorted() {
  return [...state.entries.values()].sort((a, b) =>
    (b.scanned_at || "").localeCompare(a.scanned_at || "") || (b.uploaded_at || "").localeCompare(a.uploaded_at || ""));
}

function matches(e, q) {
  if (!q) return true;
  const hay = [e.title, e.name, e.package_id, e.author, String(e.workshop_id), e.hcontent,
    ...e.capabilities.map((c) => c[0]), ...e.assemblies].join("\n").toLowerCase();
  return q.split(/\s+/).every((w) => hay.includes(w));
}

// ---- rendering ----------------------------------------------------------------------------------

function renderTabs(all) {
  const nav = $("filters");
  nav.replaceChildren();
  for (const t of TABS) {
    const b = el("button", "tab");
    b.type = "button";
    b.setAttribute("aria-pressed", String(state.tab === t.id));
    const n = all.filter(t.has).length;
    if (t.id === "alert" && n) b.classList.add("tab-alert");
    b.append(el("span", null, t.label), el("span", "tab-n", String(n)));
    b.addEventListener("click", () => {
      state.tab = t.id;
      render([], { top: true });
    });
    nav.append(b);
  }
}

// A new filter or search starts at the top of its list; an arrival keeps the row you were reading
// where it was.
function render(arrived, { top = false } = {}) {
  const all = sorted();
  renderTabs(all);
  const tab = TABS.find((t) => t.id === state.tab);
  const q = state.q.trim().toLowerCase();
  const shown = all.filter((e) => tab.has(e) && matches(e, q));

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
  if (!shown.length) frag.append(empty(all.length));
  feed.replaceChildren(frag);
  feed.setAttribute("aria-busy", String(!state.loaded));

  if (top) {
    window.scrollTo(0, 0);
    clearJump();
  } else if (anchor) {
    const again = feed.querySelector(`[data-key="${CSS.escape(anchor.key)}"]`);
    if (again) window.scrollBy(0, again.getBoundingClientRect().top - before);
  }
  const offscreen = arrived.filter((k) => shown.some((e) => e.key === k)).length;
  updateJump(window.scrollY > 120 ? offscreen : 0);
  renderReadout(all);
  renderLetters(all);
  updateTitle();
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

function empty(total) {
  const box = el("div", "empty");
  if (!state.loaded) {
    box.append(el("p", null, "Loading the newest scans."));
  } else if (!total) {
    box.append(el("p", null, isLocal()
      ? "No finished scans in the state file yet. Rows appear here as rim-sentinel scans versions."
      : "Nothing in the mods schema yet. Rows appear here as rim-sentinel syncs them."));
  } else {
    box.append(el("p", null, "No version matches this filter."));
  }
  return box;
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
  if (e.author) {
    m.append("by ", el("span", "by", e.author));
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

// One line per capability class an alert or gain named, counting versions, alerts first.
function renderReadout(all) {
  const counts = new Map();
  for (const e of all) {
    if (e.level !== "alert" && e.level !== "gain") continue;
    const counted = new Set();
    for (const [kind, keys] of e.events) {
      const tone = kind === "alert" ? "alert" : "gain";
      for (const k of keys) {
        const cls = kind === "new-assembly" ? "new assembly" : splitKey(k).cls;
        const id = `${tone}|${cls}`;
        if (counted.has(id)) continue;
        counted.add(id);
        counts.set(id, (counts.get(id) || 0) + 1);
      }
    }
  }
  const lines = [...counts].map(([id, n]) => {
    const [tone, cls] = id.split("|");
    return { tone, cls, n };
  }).sort((a, b) => (a.tone === b.tone ? b.n - a.n : a.tone === "alert" ? -1 : 1));

  const ul = $("readout");
  ul.replaceChildren();
  const box = ul.parentElement;
  box.querySelector("p")?.remove();
  if (!lines.length) {
    box.append(el("p", null, state.loaded ? "No version in the loaded rows gained an alert." : "Loading."));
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
      render([], { top: true });
    });
    const li = el("li");
    li.append(b);
    ul.append(li);
  }
}

// The newest alerts and gains as the game's letter stack: newest at the foot.
function renderLetters(all) {
  const list = $("letters");
  const picked = all.filter((e) => e.level === "alert" || e.level === "gain").slice(0, LETTERS).reverse();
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

// Brings a version's row into view, clearing a filter that hides it, and marks it for a moment.
function showRow(e) {
  const tab = TABS.find((t) => t.id === state.tab);
  if (!tab.has(e) || !matches(e, state.q.trim().toLowerCase())) {
    state.tab = "all";
    state.q = "";
    $("search").value = "";
    render([], { top: true });
  }
  const n = document.querySelector(`.row[data-key="${CSS.escape(e.key)}"]`);
  if (!n) return;
  n.scrollIntoView({ block: "center" });
  n.classList.add("sel");
  setTimeout(() => n.classList.remove("sel"), 2500);
}

function openLetter(e) {
  const tab = TABS.find((t) => t.id === state.tab);
  if (!tab.has(e) || !matches(e, state.q.trim().toLowerCase())) {
    state.tab = "all";
    state.q = "";
    $("search").value = "";
    render([], { top: true });
  }
  const n = document.querySelector(`.row[data-key="${CSS.escape(e.key)}"]`);
  n?.scrollIntoView({ block: "center" });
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
    totals.title = `${read} every ${s.interval} s; this page asks the console server every ${ASK_MS / 1000} s.`;
  }
}

function updateTitle() {
  const alerts = [...state.entries.values()].filter((e) => e.level === "alert").length;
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
  $("search").addEventListener("input", (ev) => {
    state.q = ev.target.value;
    render([], { top: true });
  });
  initTheme();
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
    if (ev.key === "/" && document.activeElement !== $("search") && !$("win").open) {
      ev.preventDefault();
      $("search").focus();
    }
  });
  // The header's relative times drift between answers that change nothing; redraw them alone.
  setInterval(renderStatus, 15000);
  render([]);
  ask();
}

init();
