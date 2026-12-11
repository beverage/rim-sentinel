"""A live feed of rim-sentinel's results, read from the mods schema in Supabase, or from the
scanner's own state file when Supabase is not set up (or with --local).

    PYTHONPATH=src python3 -m rim_sentinel.console

serves the feed at http://127.0.0.1:5310/. The server reads its source every 30 seconds and the
page asks the server every few seconds, so any number of open tabs costs one read.

The page shows one time window at a time (the last 24 hours unless it asks for another), by scan
time. The server holds every version it has loaded, in scan order: the last 24 hours at start
(--preload), and older history a day at a time when a page asks for a window that reaches further
back. The page gets its rows 50 at a time, newest first, and the window's counts over the whole
window, never only over the rows it has loaded: each tab's count, the totals and histogram of the
tab it shows, the alert readout and the newest letters. A window whose history is still loading is counted over what has loaded, and says so.

Supabase holds versions and their capability keys, never rim-sentinel's flags. The state file is
read as the rows sync would send, so for a version both hold, both give the page the same row;
Supabase can also hold versions another machine sent, and the state file can be ahead on titles
and publication times until the next run sends them. The feed works out what each version gained
over the item's previous version with the scanner's own profile.diff, so a row here says what the
scan said when that version was checked.

The secret key stays in this process, and the state file is opened read-only. The server listens
on loopback only, answers only requests addressed to localhost (a page on another site cannot
reach it through DNS rebinding), and sends Supabase only the fixed read queries below. Mod titles
and About.xml fields are written by mod authors, so the page treats every one as text, never as
markup.
"""

import argparse
import bisect
import json
import math
import os
import re
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .. import config, profile, repost
from ..remote import Remote, RemoteError, iso, missing_column, previous_from_remote, version_payload
from ..store import Store

STATIC = Path(__file__).resolve().parent / "static"
FILES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/theme.js": ("theme.js", "text/javascript; charset=utf-8"),
         "/app.css": ("app.css", "text/css; charset=utf-8"),
         "/RimWordFont.ttf": ("RimWordFont.ttf", "font/ttf")}
HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                                "font-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
}

# Every column, so one added later (file_size, the version's size in bytes as Steam reports it)
# shows up here without asking for a column an older schema lacks, which PostgREST refuses.
ROW_COLUMNS = "*,items(title,created_at,creator)"
# Fresh first versions whose matches one query reads (repost check).
SHARE_CHUNK = 40
PREV_COLUMNS = "workshop_id,hcontent,uploaded_at,scanned_at,capabilities,assemblies,rules,code_digest"
# Each read starts this far before the latest arrival seen. Read by synced_at, a write can commit
# after one that began later; read by scan time (a schema without synced_at), a row synced a little
# late lands before it.
OVERLAP = timedelta(minutes=15)
PAGE = 500
ID_CHUNK = 80
# How much older history one step of loading reads, by scan time. A poll runs between steps.
STRETCH = 86400.0
# Rows the page gets at a time, and the most it may ask for at once.
PAGE_ROWS = 50
MAX_ROWS = 500

# The page's tabs. New and First seen go by the seen state, so a first version with an alert or a
# gain counts under both.
TABS = {
    "all": lambda e: True,
    "alert": lambda e: e["level"] == "alert",
    "gain": lambda e: e["level"] == "gain",
    "new": lambda e: bool(e["new_item"]),
    "first": lambda e: e["prev"] is None and not e["new_item"],
    "quiet": lambda e: e["level"] in ("quiet", "carried"),
}
# The histogram counts each version once, by level; a carried version counts as quiet.
STACK = ("alert", "gain", "new", "first", "quiet")
# Bin widths the histogram picks from: the narrowest that keeps the window to BINS bins.
SLOTS = (300, 900, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400, 7 * 86400)
BINS = 40
LETTERS = 7
# Summaries kept for the windows pages asked about lately, so several tabs cost one count.
SUMMARIES = 16


def ts(s):
    return datetime.fromisoformat(s) if s else None


def epoch_of(s):
    """An ISO time as epoch seconds, 0.0 for none."""
    t = ts(s)
    return t.timestamp() if t else 0.0


def iso_at(epoch):
    return datetime.fromtimestamp(epoch, UTC).isoformat()


def parse_span(text):
    """Seconds in "90m", "24h" or "7d"; None for "all"."""
    if text == "all":
        return None
    m = re.fullmatch(r"(\d+)([mhd])", text or "")
    if not m or not int(m[1]):
        raise ValueError(f"not a span: {text!r} (use 90m, 24h, 7d or all)")
    return int(m[1]) * {"m": 60, "h": 3600, "d": 86400}[m[2]]


class Client:
    """The few reads the feed makes, over the mods schema's REST interface."""

    source = "supabase"

    def __init__(self, url, key, schema="mods", timeout=30):
        self.remote = Remote(url, key, schema, timeout)
        self.arrival = None  # the column rows(since=) reads by, found on first use

    def arrival_column(self):
        """synced_at, when the versions table has it: the time a scan reached the table, so a
        version synced long after its scan is still read. scanned_at in a schema made before it."""
        if self.arrival is None:
            try:
                self.get("/rest/v1/versions?select=synced_at&limit=1")
                self.arrival = "synced_at"
            except RemoteError as e:
                if not missing_column(e, "synced_at"):
                    raise
                self.arrival = "scanned_at"
        return self.arrival

    def check(self):
        self.remote.check()

    def get(self, path):
        return json.loads(self.remote.request("GET", path) or b"[]")

    def count(self, table, column):
        r = self.remote
        req = urllib.request.Request(f"{r.url}/rest/v1/{table}?select={column}", method="HEAD", headers={
            "apikey": r.key, "User-Agent": "rim-sentinel console", "Accept-Profile": r.schema,
            "Prefer": "count=exact", "Range": "0-0"})
        try:
            with urllib.request.urlopen(req, timeout=r.timeout) as resp:
                total = (resp.headers.get("Content-Range") or "").rpartition("/")[2]
        except urllib.error.HTTPError as e:
            raise RemoteError(f"Supabase HTTP {e.code} counting {table}") from None
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            raise RemoteError(f"Supabase unreachable: {type(e).__name__}") from None
        return int(total) if total.isdigit() else None

    def counts(self):
        """(items, versions) in the mods schema."""
        return self.count("items", "workshop_id"), self.count("versions", "hcontent")

    def paged(self, filters, col):
        """Every version the filters select, ordered by col, read PAGE at a time."""
        out, offset = [], 0
        while True:
            q = [("select", ROW_COLUMNS), *filters, ("order", f"{col}.asc,workshop_id.asc,hcontent.asc"),
                 ("limit", str(PAGE)), ("offset", str(offset))]
            page = self.get("/rest/v1/versions?" + urllib.parse.urlencode(q, safe="(),"))
            out += page
            offset += len(page)
            if len(page) < PAGE:
                return out

    def rows(self, since):
        """Versions that reached the table at or after `since` (see arrival_column), oldest first."""
        col = self.arrival_column()
        return self.paged([(col, f"gte.{since.isoformat()}")], col)

    def scanned(self, start, end=None):
        """Versions scanned at or after `start` and before `end` (epoch seconds; None: no end),
        oldest first."""
        filters = [("scanned_at", f"gte.{iso_at(start)}")]
        if end is not None:
            filters.append(("scanned_at", f"lt.{iso_at(end)}"))
        return self.paged(filters, "scanned_at")

    def first_scan(self):
        """When the earliest version was scanned (epoch seconds), or None for an empty table."""
        got = self.get("/rest/v1/versions?select=scanned_at&scanned_at=not.is.null&order=scanned_at.asc&limit=1")
        return epoch_of(got[0]["scanned_at"]) if got else None

    def sharing(self, rows):
        """Versions that share a packageId or an own namespace with any of rows, as rows for
        repost.merge."""
        out = []
        for i in range(0, len(rows), SHARE_CHUNK):
            chunk = rows[i:i + SHARE_CHUNK]
            pids = [r.get("package_id") for r in chunk]
            ns = [n for r in chunk for n in repost.own_namespaces(r.get("namespaces"))]
            out += self.remote.sharing(pids, ns)
        return out

    def creators_of(self, steamids):
        """{steamid: {"name", "previous"}} for those of these creators whose name is known."""
        return self.remote.creators_of(steamids)

    def dates_of(self, ids):
        """{workshop_id: created_at} for those of these items whose publication date is known."""
        out = {}
        ids = sorted(ids)
        for i in range(0, len(ids), ID_CHUNK):
            chunk = ",".join(str(int(x)) for x in ids[i:i + ID_CHUNK])
            q = {"select": "workshop_id,created_at", "workshop_id": f"in.({chunk})", "created_at": "not.is.null"}
            for it in self.get("/rest/v1/items?" + urllib.parse.urlencode(q, safe="(),")):
                out[it["workshop_id"]] = it["created_at"]
        return out

    def rows_of(self, ids):
        """Every version of these items, as rows() returns them."""
        out = []
        ids = sorted(ids)
        for i in range(0, len(ids), ID_CHUNK):
            chunk = ",".join(str(int(x)) for x in ids[i:i + ID_CHUNK])
            q = {"select": ROW_COLUMNS, "workshop_id": f"in.({chunk})", "limit": "5000"}
            out += self.get("/rest/v1/versions?" + urllib.parse.urlencode(q, safe="(),"))
        return out

    def versions_of(self, ids):
        """Every version of these items, for picking each row's previous version."""
        out = {}
        ids = sorted(ids)
        for i in range(0, len(ids), ID_CHUNK):
            chunk = ",".join(str(int(x)) for x in ids[i:i + ID_CHUNK])
            q = {"select": PREV_COLUMNS, "workshop_id": f"in.({chunk})", "limit": "5000"}
            for v in self.get("/rest/v1/versions?" + urllib.parse.urlencode(q, safe="(),")):
                out.setdefault(v["workshop_id"], []).append(v)
        return out


def local_row(v):
    """A finished version from the state file, as the mods schema returns it: the row sync would
    send, with the item sync would send beside it."""
    row = version_payload(v)
    row["items"] = {"title": v["title"] or "", "created_at": iso(v["created"]), "creator": v["creator"] or None}
    return row


class LocalClient:
    """The same reads from the scanner's state file, for running without Supabase. Each read opens
    the file read-only and closes it, so the scanner goes on writing it meanwhile."""

    source = "local"

    def __init__(self, path):
        self.path = Path(path)

    def read(self, fn):
        try:
            store = Store.reader(self.path)
            try:
                return fn(store)
            finally:
                store.close()
        except sqlite3.Error as e:
            raise RemoteError(f"cannot read {self.path}: {e}") from None

    def check(self):
        if not self.path.is_file():
            raise RemoteError(f"no state file at {self.path}")
        self.read(Store.finished_counts)

    def counts(self):
        """(items, versions), read together so they agree."""
        return self.read(Store.finished_counts)

    def rows(self, since):
        """Versions finished at or after `since`, oldest first."""
        return [local_row(v) for v in self.read(lambda s: s.finished_since(int(since.timestamp())))]

    def scanned(self, start, end=None):
        """Versions finished at or after `start` and before `end` (epoch seconds; None: no end),
        oldest first."""
        return [local_row(v) for v in self.read(lambda s: s.finished_between(start, end))]

    def first_scan(self):
        """When the earliest version finished (epoch seconds), or None."""
        first = self.read(Store.first_finished)
        return float(first) if first is not None else None

    def sharing(self, rows):
        """What the scan's own repost check reads from local state, for all of rows at once."""
        pids = [r.get("package_id") for r in rows]
        ns = sorted({n for r in rows for n in repost.own_namespaces(r.get("namespaces"))})
        if not any(pids) and not ns:
            return []
        return self.read(lambda s: s.sharing_any(pids, ns))

    def creators_of(self, steamids):
        """{steamid: {"name", "previous"}} for those of these creators whose name is known."""
        return self.read(lambda s: s.creators_of(steamids))

    def dates_of(self, ids):
        """{workshop_id: created_at} for those of these items whose publication date is known."""
        return {int(i): iso(created) for i, created in self.read(lambda s: s.created_of(ids))}

    def rows_of(self, ids):
        """Every finished version of these items, as rows() returns them."""
        return [local_row(v) for v in self.read(lambda s: s.finished_of(ids))]

    def versions_of(self, ids):
        out = {}
        for v in self.read(lambda s: s.finished_of(ids)):
            row = version_payload(v)
            out.setdefault(row["workshop_id"], []).append(row)
        return out


def pick_previous(row, versions):
    """The version the scanner compared `row` with: the item's newest other version uploaded at or
    before it (store.previous and remote.latest pick the same way)."""
    up = ts(row.get("uploaded_at"))
    if up is None:
        return None
    older = [v for v in versions if v["hcontent"] != row["hcontent"] and v.get("uploaded_at")
             and ts(v["uploaded_at"]) <= up]
    return max(older, key=lambda v: (ts(v["uploaded_at"]), v.get("scanned_at") or ""), default=None)


def level(events, prev, scan, new_item=False):
    """The row's level. An item's first version also has a seen state, which the page shows
    beside an alert or gain and which stands in for the level without one: "new" when Steam
    published the mod at most profile.FRESH_S before that upload (is_new_item), "first" when the
    mod is older and rim-sentinel is only meeting it now."""
    kinds = {k for k, _ in events}
    if "alert" in kinds:
        return "alert"
    if kinds:
        return "gain"
    if prev is None:
        return "new" if new_item else "first"
    if scan == "carried":
        return "carried"
    return "quiet"


def epoch(s):
    t = ts(s)
    return int(t.timestamp()) if t else None


def is_new_item(row, prev):
    return prev is None and profile.fresh(epoch((row.get("items") or {}).get("created_at")), epoch(row.get("uploaded_at")))


def build_entry(row, prev, shared=None, creators=None):
    """One feed entry. shared: rows for repost.merge, read for a fresh item's first version;
    creators: {steamid: {"name", "previous"}}, the Steam accounts that uploaded the mods."""
    cur = {"keys": row.get("capabilities") or {}, "asm": row.get("assemblies") or [],
           "rules": row.get("rules") or profile.FIRST_RULES}
    item = row.get("items") or {}
    new_item = is_new_item(row, prev)
    d = profile.diff(previous_from_remote(prev)["profile"] if prev else None, cur, new_item)
    events = [[kind, keys] for kind, keys in profile.events(d)]
    if new_item and shared:
        me = {"id": row["workshop_id"], "creator": item.get("creator"), "created": epoch(item.get("created_at")),
              "package_id": row.get("package_id"), "ns": row.get("namespaces")}
        keys = repost.matches(me, repost.merge(shared))
        if keys:
            events.append(["repost", keys])
    caps = sorted(cur["keys"].items(), key=lambda kv: (-profile.RANK.get(kv[1], 0), kv[0]))
    account = (creators or {}).get(item.get("creator")) or {}
    return {
        "key": f"{row['workshop_id']}:{row['hcontent']}",
        "workshop_id": row["workshop_id"], "hcontent": row["hcontent"],
        "title": item.get("title") or row.get("name") or "", "item_created_at": item.get("created_at"),
        "name": row.get("name"), "package_id": row.get("package_id_raw") or row.get("package_id"),
        "author": row.get("author"), "creator": item.get("creator"),
        "creator_name": account.get("name"), "creator_previous": account.get("previous") or [],
        "supported_versions": row.get("supported_versions") or [],
        "dependencies": row.get("dependencies") or [], "url": row.get("url"), "about_parse": row.get("about_parse"),
        "uploaded_at": row.get("uploaded_at"), "scanned_at": row.get("scanned_at"),
        "files": row.get("files"), "code_files": row.get("code_files"), "size": row.get("file_size"),
        "assemblies": cur["asm"], "capabilities": caps, "scan": row.get("scan"), "rules": cur["rules"],
        "code_changed": None if prev is None else prev.get("code_digest") != row.get("code_digest"),
        "prev": {"hcontent": prev["hcontent"], "uploaded_at": prev.get("uploaded_at")} if prev else None,
        "dropped": sorted(set(prev.get("capabilities") or {}) - set(cur["keys"])) if prev else [],
        "new_item": new_item, "events": events, "level": level(events, prev, row.get("scan"), new_item),
    }


def haystack(e):
    """What the search box looks through: the page's search reads the same fields."""
    parts = [e.get("title"), e.get("name"), e.get("package_id"), e.get("author"), e.get("creator_name"),
             str(e["workshop_id"]),
             e.get("hcontent"), *(k for k, _ in e.get("capabilities") or []), *(e.get("assemblies") or [])]
    return "\n".join(p or "" for p in parts).lower()


def stack_of(e):
    return "quiet" if e["level"] == "carried" else e["level"]


def cursor_text(key):
    """A row's place in the feed's order, for the page to ask for the rows after it."""
    return f"{-key[0]!r}|{-key[1]!r}|{key[2]}"


def parse_cursor(text):
    try:
        t, u, key = text.split("|", 2)
        return (-float(t), -float(u), key)
    except ValueError:
        return None


class View:
    """What a page shows: the versions scanned from `start` up to `to` (epoch seconds), past `to`
    as well while the window is live, narrowed by a search; `tab` narrows its rows further. tzo is
    the page's offset from UTC in minutes, so the histogram's bins start on its own hours and days."""

    __slots__ = ("live", "q", "start", "tab", "to", "tzo", "words")

    def __init__(self, start=0.0, to=None, live=True, tab="all", q="", tzo=0):
        self.to = time.time() if to is None else to
        self.start, self.live, self.tab, self.tzo = min(start, self.to), live, tab, tzo
        self.q = q.strip().lower()
        self.words = self.q.split()

    @classmethod
    def parse(cls, query, now=None):
        """From a request's query string; anything missing or malformed takes its default."""
        now = time.time() if now is None else now

        def one(name, default=""):
            return (query.get(name) or [default])[0]

        def num(name, default):
            try:
                v = float(one(name))
            except ValueError:
                return default
            return v if math.isfinite(v) else default

        to = num("to", None)
        live = one("live", "1" if to is None else "0") == "1"
        start = max(0.0, num("from", (to or now) - 86400))
        tab = one("tab", "all")
        try:
            tzo = max(-900, min(900, int(one("tzo", "0"))))
        except ValueError:
            tzo = 0
        return cls(start, to or now, live, tab if tab in TABS else "all", one("q")[:200], tzo)

    def matches(self, hay):
        return all(w in hay for w in self.words)


class Feed:
    """Every version the server has loaded, in scan order (newest first), each stamped with the
    sequence number of its last change. `covered` is how far back the feed is whole: every version
    scanned at or after it is held. Older ones can be held too (a version synced long after its
    scan), but a page sees only what is whole, so a page's rows and counts never skip a version
    that loads later."""

    def __init__(self):
        self.lock = threading.Lock()
        self.entries, self.seq = {}, 0
        self.born, self.hay, self.keys = {}, {}, {}  # by key: first seq, search text, place in order
        self.order, self.dirty = [], False
        self.covered = self.wanted = self.first = None
        self.wake = threading.Event()  # set when a page wants older history
        self.sums, self.sum_n = OrderedDict(), 0
        self.boot = str(int(time.time() * 1000))
        self.status = {"boot": self.boot, "started_at": now_iso(), "last_poll_at": None, "last_ok_at": None,
                       "error": None, "newest_scan": None, "items": None, "versions": None, "interval": None,
                       "source": None}

    def upsert(self, entry):
        """Store an entry. Returns True when it is new or changed."""
        entry = {**entry, "t": epoch_of(entry.get("scanned_at")), "u": epoch_of(entry.get("uploaded_at"))}
        key = entry["key"]
        with self.lock:
            old = self.entries.get(key)
            if old is not None and {**old, "seq": None} == {**entry, "seq": None}:
                return False
            self.seq += 1
            self.entries[key] = {**entry, "seq": self.seq}
            self.born.setdefault(key, self.seq)
            self.hay[key] = haystack(entry)
            place = (-entry["t"], -entry["u"], key)
            if self.keys.get(key) != place:
                self.keys[key] = place
                self.dirty = True
            return True

    def known(self, key):
        with self.lock:
            return self.entries.get(key)

    def entries_of(self, ids):
        """The entries of the items `ids`."""
        with self.lock:
            return [e for e in self.entries.values() if e["workshop_id"] in ids]

    def undated_firsts(self):
        """{key: workshop_id} of first versions built with no publication date for their mod."""
        with self.lock:
            return {k: e["workshop_id"] for k, e in self.entries.items()
                    if e["prev"] is None and not e.get("item_created_at")}

    def since(self, after):
        """Every entry changed after sequence number `after`, newest first."""
        with self.lock:
            changed = [e for e in self.entries.values() if e["seq"] > after]
            return {"seq": self.seq, "total": len(self.entries), "status": self._status(),
                    "entries": sorted(changed, key=lambda e: self.keys[e["key"]])}

    def set_status(self, **kw):
        with self.lock:
            self.status.update(kw)

    # ---- how far back the feed is whole -------------------------------------------------------

    def want(self, start):
        """A page shows a window from `start`: load history back to it."""
        with self.lock:
            if self.wanted is not None and start >= self.wanted:
                return
            self.wanted = start
        self.wake.set()

    def coverage(self):
        """(covered, wanted, first): how far back the feed is whole, how far back pages want it,
        and when the source's earliest version was scanned."""
        with self.lock:
            return self.covered, self.wanted, self.first

    def set_coverage(self, covered=None, first=None):
        with self.lock:
            if covered is not None:
                self.covered = covered
            if first is not None:
                self.first = first

    def _loading(self):
        if self.covered is None:
            return True
        return (self.wanted is not None and self.first is not None
                and self.covered > max(self.wanted, self.first))

    def _status(self):
        return {**self.status, "covered": self.covered, "first_scan": self.first, "loading": self._loading()}

    def status_now(self):
        with self.lock:
            return self._status()

    # ---- what a page asks for -------------------------------------------------------------------

    def _floor(self, view):
        """The earliest scan time a page sees: its window's start, or the edge of what is whole."""
        return max(view.start, self.covered) if self.covered is not None else math.inf

    def _bounds(self, view):
        """The order, and the slice of it that holds the view's window."""
        if self.dirty:
            self.order = sorted(self.keys.values())
            self.dirty = False
        floor = self._floor(view)
        if floor == math.inf:
            return self.order, 0, 0
        lo = 0 if view.live else bisect.bisect_right(self.order, (-view.to, math.inf))
        hi = bisect.bisect_right(self.order, (-floor, math.inf))
        return self.order, lo, max(lo, hi)

    def _waiting(self, view):
        """True while some of the view's window is older than what is whole and not loaded yet."""
        if self.covered is None:
            return True
        return self.first is not None and self.covered > max(view.start, self.first)

    def _takes(self, view, key):
        return TABS[view.tab](self.entries[key]) and view.matches(self.hay[key])

    def page(self, view, cursor=None, limit=PAGE_ROWS):
        """Up to `limit` rows of the view, newest first, after `cursor` (a place in the order, as
        parse_cursor reads it). more: rows past these are loaded. waiting: rows past these may still
        come as older history loads. covered: how far back the feed was whole for this answer."""
        with self.lock:
            order, lo, hi = self._bounds(view)
            if cursor is not None:
                lo = max(lo, bisect.bisect_right(order, cursor))
            rows, i = [], lo
            while i < hi and len(rows) < limit:
                if self._takes(view, order[i][2]):
                    rows.append(self.entries[order[i][2]])
                i += 1
            more = any(self._takes(view, order[j][2]) for j in range(i, hi))
            last = self.keys[rows[-1]["key"]] if rows else cursor
            return {"seq": self.seq, "rows": rows, "cursor": cursor_text(last) if last else None,
                    "more": more, "waiting": not more and self._waiting(view), "covered": self.covered}

    def changes(self, view, after, upto=None):
        """What changed after sequence number `after`: the changed rows the view shows down to
        `upto` (the place of the last row the page has loaded; None for every row), and the keys
        of rows a page may hold that the view no longer shows. A row past `upto` reaches the page
        with its page of rows instead."""
        with self.lock:
            floor = self._floor(view)
            changed, gone = [], []
            for key, e in self.entries.items():
                if e["seq"] <= after:
                    continue
                inside = e["t"] >= floor and (view.live or e["t"] < view.to)
                if inside and self._takes(view, key):
                    if upto is None or self.keys[key] <= upto:
                        changed.append(e)
                elif self.born[key] <= after:
                    gone.append(key)
            changed.sort(key=lambda e: self.keys[e["key"]])
            return {"seq": self.seq, "changed": changed, "gone": gone}

    def summary(self, view):
        """The view's window counted whole (as far as it is loaded): each tab's count, and the
        versions, mods and histogram by level of the view's tab, all under the search; and, over the
        window alone, its alerts, the alert readout and the newest letters. Its id changes whenever
        any of it can."""
        with self.lock:
            k = (self.seq, self.covered, self.first, view.start, view.to, view.live, view.tab, view.q, view.tzo)
            if k in self.sums:
                self.sums.move_to_end(k)
                return self.sums[k]
            out = self._count(view)
            self.sum_n += 1
            out["id"] = f"{self.boot}.{self.sum_n}"
            self.sums[k] = out
            if len(self.sums) > SUMMARIES:
                self.sums.popitem(last=False)
            return out

    def _count(self, view):
        order, lo, hi = self._bounds(view)
        if view.start > 0:
            start = view.start
        else:  # all time: from the first scan
            start = self.first if self.first is not None else view.to
        span = max(view.to - start, 60.0)
        slot = next((s for s in SLOTS if span / s <= BINS), math.ceil(span / BINS / 86400) * 86400)
        shift = view.tzo * 60
        b0 = math.floor((start + shift) / slot) * slot - shift
        n = max(1, math.ceil((view.to - b0) / slot))
        bins = [dict.fromkeys(STACK, 0) for _ in range(n)]
        tabs, mods, versions, shown = dict.fromkeys(TABS, 0), set(), 0, TABS[view.tab]
        readout, letters, alerts = {}, [], 0
        for i in range(lo, hi):
            key = order[i][2]
            e = self.entries[key]
            alerts += e["level"] == "alert"
            if e["level"] in ("alert", "gain"):
                if len(letters) < LETTERS:
                    letters.append(e)
                counted = set()
                for kind, keys in e["events"]:
                    tone = "alert" if kind == "alert" else "gain"
                    for k in keys:
                        line = (tone, "new assembly" if kind == "new-assembly" else str(k).split("|")[0])
                        if line not in counted:
                            counted.add(line)
                            readout[line] = readout.get(line, 0) + 1
            if not view.matches(self.hay[key]):
                continue
            for name, has in TABS.items():
                tabs[name] += bool(has(e))
            if not shown(e):
                continue
            versions += 1
            mods.add(e["workshop_id"])
            bins[min(n - 1, max(0, int((e["t"] - b0) // slot)))][stack_of(e)] += 1
        lines = sorted(readout.items(), key=lambda kv: (kv[0][0] != "alert", -kv[1]))
        return {"start": start, "to": view.to, "live": view.live, "tab": view.tab, "versions": versions, "mods": len(mods),
                "tabs": tabs, "alerts": alerts, "slot": slot, "bins": [{"t": b0 + i * slot, **b} for i, b in enumerate(bins)],
                "readout": [{"tone": tone, "cls": cls, "n": c} for (tone, cls), c in lines],
                "letters": letters, "covered": self.covered, "first_scan": self.first,
                "partial": self._waiting(view)}


def now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


class Poller:
    def __init__(self, client, feed, interval=30.0, preload=None, log=None, clock=time.time):
        """preload: seconds of history to load at start, None for all of it."""
        self.client, self.feed, self.interval, self.preload, self.clock = client, feed, interval, preload, clock
        # newest: the latest scan time seen, for the header. cursor: the latest arrival time seen
        # (synced_at where the source has it, else the scan time), where the next read starts.
        self.newest = self.cursor = None
        self.stop = threading.Event()
        self.log = log or (lambda msg: None)
        feed.set_status(interval=interval, source=getattr(client, "source", None))

    def poll_once(self):
        """Read what is new since the last poll and fold it into the feed (at start: the preload
        window). Returns rows changed."""
        self.feed.set_coverage(first=self.client.first_scan())
        covered, _, _ = self.feed.coverage()
        if covered is None:
            start = max(0.0, self.clock() - self.preload) if self.preload else 0.0
            n, warn = self._fold(self.client.scanned(start), arrivals=True)
            self.feed.set_coverage(covered=start)
            if self.cursor is None:
                # Nothing scanned in the window: read arrivals from its start, by the source's own
                # clock, which stamps them, rather than this machine's.
                self.cursor = datetime.fromtimestamp(start, UTC)
        else:
            rows = self.client.rows(since=self.cursor - OVERLAP)
            n, warn = self._fold(rows + self._undated_again(rows), arrivals=True)
        items, versions = self.client.counts()
        self.feed.set_status(last_ok_at=now_iso(), error=None, warning=warn, items=items, versions=versions,
                             newest_scan=self.newest.isoformat() if self.newest else None)
        return n

    def backfill_once(self):
        """Load one stretch of the older history a page asked for. True when it read one."""
        covered, wanted, first = self.feed.coverage()
        if covered is None or wanted is None or covered <= wanted:
            return False
        if first is None or covered <= first:  # nothing older to read
            self.feed.set_coverage(covered=wanted)
            return False
        start = max(wanted, first, covered - STRETCH)
        n, warn = self._fold(self.client.scanned(start, covered), arrivals=False)
        self.feed.set_coverage(covered=start)
        if warn:
            self.feed.set_status(warning=warn)
        self.log(f"history back to {datetime.fromtimestamp(start):%d %b %H:%M}: {n} version{'s' if n != 1 else ''}")
        return True

    def _fold(self, rows, arrivals):
        """Build and store the entries of rows. arrivals: rows read by arrival, whose arrival times
        move the cursor. Rows read from older history never do: a late arrival among them could
        carry the cursor past rows that arrived before it. Returns (rows changed, warning)."""
        fresh = [r for r in rows if self._changed(r)]
        prevs = self.client.versions_of({r["workshop_id"] for r in fresh}) if fresh else {}
        fresh += self._previous_moved(fresh, prevs)
        picked = {id(r): pick_previous(r, prevs.get(r["workshop_id"], [])) for r in fresh}
        first = [r for r in fresh if is_new_item(r, picked[id(r)])]
        shared, warn = [], None
        if first:
            try:
                shared = self.client.sharing(first)
            except RemoteError as e:  # the feed goes on without the repost check; the header says why
                warn = f"repost check is off: {e}"
                self.log(warn)
        accounts = {}
        creators = {(r.get("items") or {}).get("creator") for r in fresh} - {None, ""}
        if creators:
            try:
                accounts = self.client.creators_of(creators)
            except RemoteError as e:  # the feed goes on with About.xml's author only
                warn = warn or f"creators' Steam names are off: {e}"
                self.log(f"creators' Steam names are off: {e}")
        n = 0
        for r in sorted(fresh, key=lambda r: r["scanned_at"] or ""):
            n += self.feed.upsert(build_entry(r, picked[id(r)], shared, accounts))
        for r in rows:
            t = ts(r.get("scanned_at"))
            if t and (self.newest is None or t > self.newest):
                self.newest = t
            a = ts(r.get("synced_at")) or t
            if arrivals and a and (self.cursor is None or a > self.cursor):
                self.cursor = a
        return n, warn

    def _undated_again(self, rows):
        """First versions the feed holds with no publication date for their mod, read again once
        the source has a date for the mod, unless rows has them already. The date can reach the
        source after the version, and only it tells a new mod from one seen for the first time.
        Each poll asks only for the dates; a mod that never gets one costs that small read."""
        have = {f"{r['workshop_id']}:{r['hcontent']}" for r in rows}
        want = {k: wid for k, wid in self.feed.undated_firsts().items() if k not in have}
        if want:
            dated = self.client.dates_of(set(want.values()))
            want = {k: wid for k, wid in want.items() if wid in dated}
        if not want:
            return []
        return [r for r in self.client.rows_of(set(want.values())) if f"{r['workshop_id']}:{r['hcontent']}" in want]

    def _previous_moved(self, fresh, prevs):
        """Entries the feed holds for the items in fresh, built against a previous version that is
        no longer the one pick_previous chooses, read again to be rebuilt. A version that reaches
        the source after a newer one of the same item (a scan retried later, say) is that newer
        one's previous version."""
        have = {f"{r['workshop_id']}:{r['hcontent']}" for r in fresh}
        moved = {e["key"]: e["workshop_id"] for e in self.feed.entries_of(set(prevs))
                 if e["key"] not in have
                 and (pick_previous(e, prevs[e["workshop_id"]]) or {}).get("hcontent") != (e["prev"] or {}).get("hcontent")}
        if not moved:
            return []
        return [r for r in self.client.rows_of(set(moved.values())) if f"{r['workshop_id']}:{r['hcontent']}" in moved]

    def _changed(self, r):
        old = self.feed.known(f"{r['workshop_id']}:{r['hcontent']}")
        now = (r.get("scanned_at"), r.get("rules") or profile.FIRST_RULES, (r.get("items") or {}).get("created_at"))
        return old is None or (old["scanned_at"], old["rules"], old["item_created_at"]) != now

    def run(self):
        """Poll every interval; between polls, load the older history pages ask for."""
        due = 0.0
        while not self.stop.is_set():
            if time.monotonic() >= due:
                self.feed.set_status(last_poll_at=now_iso())
                n = self._guarded(self.poll_once)
                if n:
                    self.log(f"{n} version{'s' if n != 1 else ''} in")
                due = time.monotonic() + self.interval
                continue
            self.feed.wake.clear()
            if self._guarded(self.backfill_once):
                continue
            self.feed.wake.wait(max(0.0, due - time.monotonic()))

    def _guarded(self, step):
        """step(), with what goes wrong put in the header and the log instead of stopping the feed."""
        try:
            return step()
        except RemoteError as e:
            self.feed.set_status(error=str(e))
            self.log(str(e))
        except Exception as e:  # noqa: BLE001 - a bad row must not stop the feed; the header says what broke
            self.feed.set_status(error=f"{type(e).__name__}: {e}")
            self.log(f"{step.__name__} failed: {type(e).__name__}: {e}")
        return None


def host_allowed(host, port):
    return host in {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}


def answer(feed, path, query):
    """/api/page: a page of rows of the window the query names, after `cursor`, with the window's
    summary on the first page. /api/feed: what changed in it after sequence number `after` down
    to `upto`, with its summary unless the page already holds that one (`have`). Either asks the
    poller for the window's history."""

    def one(name, default=""):
        return (query.get(name) or [default])[0]

    def number(name, default, lo, hi):
        try:
            return max(lo, min(hi, int(one(name))))
        except ValueError:
            return default

    view = View.parse(query)
    feed.want(view.start)
    if path == "/api/page":
        cursor = parse_cursor(one("cursor")) if one("cursor") else None
        out = feed.page(view, cursor, number("limit", PAGE_ROWS, 1, MAX_ROWS))
        if cursor is None:
            out["summary"] = feed.summary(view)
    else:
        # upto: the place of the page's last row; "top" when it has none yet and more are coming.
        upto = None
        if "upto" in query:
            upto = (-math.inf,) if one("upto") == "top" else parse_cursor(one("upto"))
        out = feed.changes(view, number("after", 0, 0, sys.maxsize), upto)
        summary = feed.summary(view)
        if summary["id"] != one("have"):
            out["summary"] = summary
    out["status"] = feed.status_now()
    return out


def make_handler(feed, port):
    class Handler(BaseHTTPRequestHandler):
        server_version = "rim-sentinel-console"
        sys_version = ""

        def send(self, code, body, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in HEADERS.items():
                self.send_header(k, v)
            try:
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass  # the page gave up waiting (it times a request out) and closed the socket

        def do_GET(self):
            if not host_allowed(self.headers.get("Host", ""), port):
                return self.send(403, b"forbidden\n", "text/plain; charset=utf-8")
            url = urllib.parse.urlsplit(self.path)
            if url.path in ("/api/page", "/api/feed"):
                body = json.dumps(answer(feed, url.path, urllib.parse.parse_qs(url.query)), separators=(",", ":"))
                return self.send(200, body.encode("utf-8"), "application/json")
            if url.path in FILES:
                name, ctype = FILES[url.path]
                return self.send(200, (STATIC / name).read_bytes(), ctype)
            return self.send(404, b"not found\n", "text/plain; charset=utf-8")

        do_HEAD = do_GET

        def log_message(self, fmt, *args):
            pass

    return Handler


class SettingsError(Exception):
    pass


def client_for(cfg, local=False):
    """The scanner's state file with `local` or when no Supabase setting is given at all, else
    Supabase. A Supabase setting given without the rest is an error, not a quiet fall back to
    the state file."""
    if local:
        return LocalClient(cfg.db)
    if cfg.supabase_url and cfg.supabase_key:
        return Client(cfg.supabase_url, cfg.supabase_key)
    if cfg.supabase_url or cfg.supabase_key or cfg.supabase_env:
        where = f" ({cfg.supabase_env} was read for them)" if cfg.supabase_env else ""
        raise SettingsError(f"Supabase settings are incomplete: SUPABASE_URL and SUPABASE_SECRET_KEY must both "
                            f"be set{where}. Use --local to read the state file instead.")
    return LocalClient(cfg.db)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m rim_sentinel.console",
                                 description="Serve a live feed of rim-sentinel's results from Supabase, or from "
                                             "the scanner's state file when Supabase is not set up.")
    ap.add_argument("--port", type=int, default=5310)
    ap.add_argument("--interval", type=float, default=30.0, help="seconds between reads (default 30)")
    ap.add_argument("--preload", default="24h", metavar="SPAN",
                    help="history to load at start, as 90m, 24h or 7d, or all (default 24h); a page that "
                         "shows an earlier window loads the rest")
    ap.add_argument("--env", help="a KEY=VALUE file holding SUPABASE_URL and SUPABASE_SECRET_KEY "
                                  "(the same as setting SUPABASE_ENV)")
    ap.add_argument("--local", action="store_true",
                    help="read the state file in RIM_SENTINEL_DATA even when Supabase is set up")
    args = ap.parse_args(argv)
    try:
        preload = parse_span(args.preload)
    except ValueError as e:
        ap.error(f"--preload: {e}")
    if args.env:
        os.environ["SUPABASE_ENV"] = str(Path(args.env).expanduser())
    cfg = config.load()
    try:
        client = client_for(cfg, args.local)
    except SettingsError as e:
        sys.exit(str(e))
    try:
        client.check()
    except RemoteError as e:
        if client.source == "supabase":
            sys.exit(f"Supabase: {e}")
        why = "" if args.local else "No Supabase settings (SUPABASE_URL and SUPABASE_SECRET_KEY), and "
        advice = (": run rim-sentinel first, or set RIM_SENTINEL_DATA to the folder it writes to"
                  if not client.path.is_file() else "")
        sys.exit(f"{why}{e}{advice}.")

    def log(msg):
        print(f"{datetime.now():%H:%M:%S} {msg}", flush=True)

    feed = Feed()
    poller = Poller(client, feed, args.interval, preload, log)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(feed, args.port))
    server.daemon_threads = True
    threading.Thread(target=poller.run, name="poller", daemon=True).start()
    source = "Supabase" if client.source == "supabase" else str(cfg.db)
    log(f"rim-sentinel console on http://127.0.0.1:{args.port}/, reading {source} (Ctrl-C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        poller.stop.set()
        feed.wake.set()
        server.server_close()
