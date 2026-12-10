"""A live feed of rim-sentinel's results, read from the mods schema in Supabase, or from the
scanner's own state file when Supabase is not set up (or with --local).

    PYTHONPATH=src python3 -m rim_sentinel.console

serves the feed at http://127.0.0.1:5310/. The server reads its source every 30 seconds and the
page asks the server every few seconds, so any number of open tabs costs one read.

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
import json
import os
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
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


def ts(s):
    return datetime.fromisoformat(s) if s else None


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

    def rows(self, since=None, newest=None):
        """Versions that reached the table at or after `since` (see arrival_column), oldest first; or
        the newest `newest` versions by scan time."""
        col = self.arrival_column() if since is not None else None
        out, offset = [], 0
        while True:
            q = {"select": ROW_COLUMNS, "limit": str(PAGE), "offset": str(offset)}
            if since is not None:
                q.update({col: f"gte.{since.isoformat()}", "order": f"{col}.asc,workshop_id.asc,hcontent.asc"})
            else:
                q.update({"order": "scanned_at.desc,workshop_id.asc", "limit": str(min(PAGE, newest - offset))})
            page = self.get("/rest/v1/versions?" + urllib.parse.urlencode(q, safe="(),"))
            out += page
            offset += len(page)
            if len(page) < int(q["limit"]) or (since is None and offset >= newest):
                return out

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

    def rows(self, since=None, newest=None):
        """Versions finished at or after `since`, oldest first; or the newest `newest` versions."""
        if since is not None:
            got = self.read(lambda s: s.finished_since(int(since.timestamp())))
        else:
            got = self.read(lambda s: s.finished_newest(newest))
        return [local_row(v) for v in got]

    def sharing(self, rows):
        """What the scan's own repost check reads from local state, for all of rows at once."""
        pids = [r.get("package_id") for r in rows]
        ns = sorted({n for r in rows for n in repost.own_namespaces(r.get("namespaces"))})
        if not any(pids) and not ns:
            return []
        return self.read(lambda s: s.sharing_any(pids, ns))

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


def build_entry(row, prev, shared=None):
    """One feed entry. shared: rows for repost.merge, read for a fresh item's first version."""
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
    return {
        "key": f"{row['workshop_id']}:{row['hcontent']}",
        "workshop_id": row["workshop_id"], "hcontent": row["hcontent"],
        "title": item.get("title") or row.get("name") or "", "item_created_at": item.get("created_at"),
        "name": row.get("name"), "package_id": row.get("package_id_raw") or row.get("package_id"),
        "author": row.get("author"), "supported_versions": row.get("supported_versions") or [],
        "dependencies": row.get("dependencies") or [], "url": row.get("url"), "about_parse": row.get("about_parse"),
        "uploaded_at": row.get("uploaded_at"), "scanned_at": row.get("scanned_at"),
        "files": row.get("files"), "code_files": row.get("code_files"), "size": row.get("file_size"),
        "assemblies": cur["asm"], "capabilities": caps, "scan": row.get("scan"), "rules": cur["rules"],
        "code_changed": None if prev is None else prev.get("code_digest") != row.get("code_digest"),
        "prev": {"hcontent": prev["hcontent"], "uploaded_at": prev.get("uploaded_at")} if prev else None,
        "dropped": sorted(set(prev.get("capabilities") or {}) - set(cur["keys"])) if prev else [],
        "new_item": new_item, "events": events, "level": level(events, prev, row.get("scan"), new_item),
    }


class Feed:
    """The entries the page shows, each stamped with the sequence number of its last change, so a
    page asks only for what changed since the number it last saw."""

    def __init__(self, cap=1500):
        self.lock = threading.Lock()
        self.entries, self.seq, self.cap = {}, 0, cap
        self.boot = str(int(time.time() * 1000))
        self.status = {"boot": self.boot, "started_at": now_iso(), "last_poll_at": None, "last_ok_at": None,
                       "error": None, "newest_scan": None, "items": None, "versions": None, "interval": None,
                       "source": None}

    def upsert(self, entry):
        """Store an entry. Returns True when it is new or changed."""
        with self.lock:
            old = self.entries.get(entry["key"])
            if old is not None and {**old, "seq": None} == {**entry, "seq": None}:
                return False
            self.seq += 1
            self.entries[entry["key"]] = {**entry, "seq": self.seq}
            if len(self.entries) > self.cap:
                for k, _ in sorted(self.entries.items(), key=lambda kv: kv[1]["scanned_at"] or "")[:len(self.entries) - self.cap]:
                    del self.entries[k]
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
        with self.lock:
            changed = [e for e in self.entries.values() if e["seq"] > after]
            return {"seq": self.seq, "total": len(self.entries), "status": dict(self.status),
                    "entries": sorted(changed, key=lambda e: e["scanned_at"] or "", reverse=True)}

    def set_status(self, **kw):
        with self.lock:
            self.status.update(kw)


def now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


class Poller:
    def __init__(self, client, feed, interval=30.0, backlog=500, log=None):
        self.client, self.feed, self.interval, self.backlog = client, feed, interval, backlog
        # newest: the latest scan time seen, for the header. cursor: the latest arrival time seen
        # (synced_at where the source has it, else the scan time), where the next read starts.
        self.newest = self.cursor = None
        self.stop = threading.Event()
        self.log = log or (lambda msg: None)
        feed.set_status(interval=interval, source=getattr(client, "source", None))

    def poll_once(self):
        """Read what is new since the last poll and fold it into the feed. Returns rows changed."""
        since = self.cursor - OVERLAP if self.cursor else None
        rows = self.client.rows(since=since) if since else self.client.rows(newest=self.backlog)
        fresh = [r for r in rows + self._undated_again(rows) if self._changed(r)]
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
        n = 0
        for r in sorted(fresh, key=lambda r: r["scanned_at"] or ""):
            n += self.feed.upsert(build_entry(r, picked[id(r)], shared))
        for r in rows:
            t = ts(r.get("scanned_at"))
            if t and (self.newest is None or t > self.newest):
                self.newest = t
            a = ts(r.get("synced_at")) or t
            if a and (self.cursor is None or a > self.cursor):
                self.cursor = a
        items, versions = self.client.counts()
        self.feed.set_status(last_ok_at=now_iso(), error=None, warning=warn, items=items, versions=versions,
                             newest_scan=self.newest.isoformat() if self.newest else None)
        return n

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
        while not self.stop.is_set():
            self.feed.set_status(last_poll_at=now_iso())
            try:
                n = self.poll_once()
                if n:
                    self.log(f"{n} version{'s' if n != 1 else ''} in")
            except RemoteError as e:
                self.feed.set_status(error=str(e))
                self.log(str(e))
            except Exception as e:  # noqa: BLE001 - a bad row must not stop the feed; the header says what broke
                self.feed.set_status(error=f"{type(e).__name__}: {e}")
                self.log(f"poll failed: {type(e).__name__}: {e}")
            self.stop.wait(self.interval)


def host_allowed(host, port):
    return host in {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}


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
            if url.path == "/api/feed":
                try:
                    after = int(urllib.parse.parse_qs(url.query).get("after", ["0"])[0])
                except ValueError:
                    after = 0
                body = json.dumps(feed.since(after), separators=(",", ":")).encode("utf-8")
                return self.send(200, body, "application/json")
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
    ap.add_argument("--backlog", type=int, default=500, help="versions to load at start (default 500)")
    ap.add_argument("--env", help="a KEY=VALUE file holding SUPABASE_URL and SUPABASE_SECRET_KEY "
                                  "(the same as setting SUPABASE_ENV)")
    ap.add_argument("--local", action="store_true",
                    help="read the state file in RIM_SENTINEL_DATA even when Supabase is set up")
    args = ap.parse_args(argv)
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

    feed = Feed(cap=max(1500, args.backlog))
    poller = Poller(client, feed, args.interval, args.backlog, log)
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
        server.server_close()
