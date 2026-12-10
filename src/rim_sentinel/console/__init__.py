"""A live feed of rim-sentinel's results, read from the mods schema in Supabase.

    SUPABASE_ENV=~/.config/rimworld-logs-db/env python -m rim_sentinel.console

serves the feed at http://127.0.0.1:5310/. The server polls Supabase every 30 seconds and the
page asks the server every few seconds, so any number of open tabs costs one Supabase poll.

Supabase holds versions and their capability keys, never rim-sentinel's flags. The feed works
out what each version gained over the item's previous version with the scanner's own
profile.diff, so a row here says what the scan said when that version was checked.

The secret key stays in this process. The server listens on loopback only, answers only
requests addressed to localhost (a page on another site cannot reach it through DNS
rebinding), and sends Supabase only the fixed read queries below. Mod titles and About.xml
fields are written by mod authors, so the page treats every one as text, never as markup.
"""

import argparse
import json
import os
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
from ..remote import Remote, RemoteError, previous_from_remote

STATIC = Path(__file__).resolve().parent / "static"
FILES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/theme.js": ("theme.js", "text/javascript; charset=utf-8"),
         "/app.css": ("app.css", "text/css; charset=utf-8")}
HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                                "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
}

# Every column, so one added later (file_size, the version's size in bytes as Steam reports it)
# shows up here without asking for a column an older schema lacks, which PostgREST refuses.
ROW_COLUMNS = "*,items(title,created_at,creator)"
# Fresh first versions whose matches one query reads (repost check).
SHARE_CHUNK = 40
PREV_COLUMNS = "workshop_id,hcontent,uploaded_at,scanned_at,capabilities,assemblies,rules,code_digest"
# Rows synced late, or rescanned, can land with a scanned_at a little before the newest seen.
OVERLAP = timedelta(minutes=15)
PAGE = 500
ID_CHUNK = 80


def ts(s):
    return datetime.fromisoformat(s) if s else None


class Client:
    """The few reads the feed makes, over the mods schema's REST interface."""

    def __init__(self, url, key, schema="mods", timeout=30):
        self.remote = Remote(url, key, schema, timeout)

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

    def rows(self, since=None, newest=None):
        """Versions scanned at or after `since`, oldest first; or the newest `newest` versions."""
        out, offset = [], 0
        while True:
            q = {"select": ROW_COLUMNS, "limit": str(PAGE), "offset": str(offset)}
            if since is not None:
                q.update({"scanned_at": f"gte.{since.isoformat()}", "order": "scanned_at.asc,workshop_id.asc"})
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


def pick_previous(row, versions):
    """The version the scanner compared `row` with: the item's newest other version uploaded at or
    before it (store.previous and remote.latest pick the same way)."""
    up = ts(row.get("uploaded_at"))
    if up is None:
        return None
    older = [v for v in versions if v["hcontent"] != row["hcontent"] and v.get("uploaded_at")
             and ts(v["uploaded_at"]) <= up]
    return max(older, key=lambda v: (ts(v["uploaded_at"]), v.get("scanned_at") or ""), default=None)


def level(events, prev, scan):
    kinds = {k for k, _ in events}
    if "alert" in kinds:
        return "alert"
    if kinds:
        return "gain"
    if prev is None:
        return "first"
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
        "new_item": new_item, "events": events, "level": level(events, prev, row.get("scan")),
    }


class Feed:
    """The entries the page shows, each stamped with the sequence number of its last change, so a
    page asks only for what changed since the number it last saw."""

    def __init__(self, cap=1500):
        self.lock = threading.Lock()
        self.entries, self.seq, self.cap = {}, 0, cap
        self.boot = str(int(time.time() * 1000))
        self.status = {"boot": self.boot, "started_at": now_iso(), "last_poll_at": None, "last_ok_at": None,
                       "error": None, "newest_scan": None, "items": None, "versions": None, "interval": None}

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
        self.newest = None
        self.stop = threading.Event()
        self.log = log or (lambda msg: None)
        feed.set_status(interval=interval)

    def poll_once(self):
        """Read what is new since the last poll and fold it into the feed. Returns rows changed."""
        since = self.newest - OVERLAP if self.newest else None
        rows = self.client.rows(since=since) if since else self.client.rows(newest=self.backlog)
        fresh = [r for r in rows if self._changed(r)]
        prevs = self.client.versions_of({r["workshop_id"] for r in fresh}) if fresh else {}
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
        items, versions = self.client.count("items", "workshop_id"), self.client.count("versions", "hcontent")
        self.feed.set_status(last_ok_at=now_iso(), error=None, warning=warn, items=items, versions=versions,
                             newest_scan=self.newest.isoformat() if self.newest else None)
        return n

    def _changed(self, r):
        old = self.feed.known(f"{r['workshop_id']}:{r['hcontent']}")
        return old is None or (old["scanned_at"], old["rules"]) != (r.get("scanned_at"), r.get("rules") or profile.FIRST_RULES)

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
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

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


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m rim_sentinel.console",
                                 description="Serve a live feed of rim-sentinel's results from Supabase.")
    ap.add_argument("--port", type=int, default=5310)
    ap.add_argument("--interval", type=float, default=30.0, help="seconds between Supabase polls (default 30)")
    ap.add_argument("--backlog", type=int, default=500, help="versions to load at start (default 500)")
    ap.add_argument("--env", help="a KEY=VALUE file holding SUPABASE_URL and SUPABASE_SECRET_KEY "
                                  "(the same as setting SUPABASE_ENV)")
    args = ap.parse_args(argv)
    if args.env:
        os.environ["SUPABASE_ENV"] = str(Path(args.env).expanduser())
    cfg = config.load()
    if not (cfg.supabase_url and cfg.supabase_key):
        sys.exit("No Supabase settings: set SUPABASE_URL and SUPABASE_SECRET_KEY, or point --env or "
                 "SUPABASE_ENV at a file holding them.")
    client = Client(cfg.supabase_url, cfg.supabase_key)
    try:
        client.remote.check()
    except RemoteError as e:
        sys.exit(f"Supabase: {e}")

    def log(msg):
        print(f"{datetime.now():%H:%M:%S} {msg}", flush=True)

    feed = Feed(cap=max(1500, args.backlog))
    poller = Poller(client, feed, args.interval, args.backlog, log)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(feed, args.port))
    server.daemon_threads = True
    threading.Thread(target=poller.run, name="poller", daemon=True).start()
    log(f"rim-sentinel console on http://127.0.0.1:{args.port}/ (Ctrl-C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        poller.stop.set()
        server.server_close()
