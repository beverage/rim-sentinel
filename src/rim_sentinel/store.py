"""State in one SQLite file: items, the versions seen of each, events, runs, and the poll checkpoint.

A finished version is marked unsynced until it reaches the mods schema in Supabase, so a run
that cannot reach Supabase loses nothing: the next one sends it. Events and runs wait the same
way for the sentinel schema; an event goes only after its version, which it refers to. An item is marked unsynced the
same way when its title, creator or publication time changes, so Supabase gets the change even
when no new version comes with it. Subscriber counts stay here, to order the queue, and are
never sent. Each creator's Steam name is kept beside the items, with the names it had before, and
is sent whenever it is read again.
"""

import json
import sqlite3
from pathlib import Path

from . import links

SCHEMA = """
CREATE TABLE IF NOT EXISTS items(
    id TEXT PRIMARY KEY, title TEXT, creator TEXT, subs INTEGER, seen INTEGER, created INTEGER,
    synced INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS versions(
    id TEXT, hcontent TEXT, time_updated INTEGER, file_size INTEGER, why TEXT,
    queued INTEGER, status TEXT, tries INTEGER DEFAULT 0, done INTEGER, error TEXT,
    profile TEXT, files TEXT, meta TEXT, synced INTEGER DEFAULT 0,
    PRIMARY KEY (id, hcontent));
CREATE INDEX IF NOT EXISTS versions_status ON versions(status);
CREATE TABLE IF NOT EXISTS events(
    n INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER, id TEXT, hcontent TEXT, kind TEXT, detail TEXT,
    rules TEXT, summary TEXT, evidence TEXT, synced INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS runs(
    n INTEGER PRIMARY KEY AUTOINCREMENT, record TEXT, synced INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS creators(
    steamid TEXT PRIMARY KEY, name TEXT, profile_url TEXT, previous TEXT, checked INTEGER,
    synced INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
"""

DONE = ("scanned", "carried")
# Columns added after the first deployment, for state files made before them. An items.synced
# added this way starts at 0, so the next sync sends every item once more.
# Events from before rules, summary and evidence were kept have them filled when they are sent
# (remote.event_rows).
ADDED = {"items": {"created": "INTEGER", "synced": "INTEGER DEFAULT 0", "desc_links": "TEXT", "desc_read": "INTEGER",
                   "source_links": "TEXT", "channel_links": "TEXT"},
         "versions": {"synced": "INTEGER DEFAULT 0"},
         "events": {"rules": "TEXT", "summary": "TEXT", "evidence": "TEXT", "synced": "INTEGER DEFAULT 0"}}
# Finished versions with their item's title, creator and publication time.
FINISHED = ("SELECT v.*, i.title, i.creator, i.created FROM versions v JOIN items i USING(id)"
            " WHERE v.status IN ('scanned','carried')")
# Each item's newest finished version whose About.xml was read (ok or by the fallback) before its
# links were.
ABOUT_WITHOUT_LINKS = (
    "FROM versions v JOIN items i USING(id) WHERE v.status IN ('scanned','carried')"
    " AND json_extract(v.meta, '$.about.about_parse') IN ('ok','fallback') AND json_extract(v.meta, '$.about.links') IS NULL"
    " AND v.time_updated = (SELECT MAX(time_updated) FROM versions w WHERE w.id=v.id AND w.status IN ('scanned','carried'))")
# Items with a finished version whose description was never read for links, or that Steam left out
# (or returned without a description) when last asked, before the time given.
WITHOUT_DESC_LINKS = (
    "FROM items i WHERE (desc_links IS NULL OR (desc_links='null' AND COALESCE(desc_read, 0) < ?))"
    " AND EXISTS (SELECT 1 FROM versions v WHERE v.id=i.id AND v.status IN ('scanned','carried'))")
# An item Steam left out is asked about again after this long.
DESC_RETRY_S = 7 * 86400
# Most ids one IN (...) list holds.
ID_CHUNK = 500
# An item's fields as enqueue keeps them: the listing's, unless it left one empty.
KEEP_TITLE = "COALESCE(NULLIF(excluded.title, ''), title)"
KEEP_CREATOR = "COALESCE(NULLIF(excluded.creator, ''), creator)"
KEEP_CREATED = "COALESCE(excluded.created, created)"


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(str(path), timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        for table, cols in ADDED.items():
            have = {r["name"] for r in self.db.execute(f"PRAGMA table_info({table})")}
            for col, decl in cols.items():
                if col not in have:
                    self.db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
        self.db.commit()

    @classmethod
    def reader(cls, path):
        """An existing state file opened read-only, for a reader beside a running scanner: it
        creates no tables, writes nothing, and fails if the file is missing."""
        s = cls.__new__(cls)
        s.db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=30)
        s.db.row_factory = sqlite3.Row
        return s

    def close(self):
        self.db.close()

    def finished_since(self, since):
        """Finished versions done at or after `since` (epoch seconds), oldest first."""
        return self.db.execute(FINISHED + " AND v.done>=? ORDER BY v.done, CAST(v.id AS INTEGER)", (since,)).fetchall()

    def finished_between(self, start, end=None):
        """Finished versions done at or after `start` and before `end` (epoch seconds; None: no
        end), oldest first."""
        if end is None:
            return self.finished_since(start)
        return self.db.execute(FINISHED + " AND v.done>=? AND v.done<? ORDER BY v.done, CAST(v.id AS INTEGER)",
                               (start, end)).fetchall()

    def first_finished(self):
        """When the earliest finished version was done (epoch seconds), or None."""
        return self.db.execute("SELECT MIN(done) FROM versions WHERE status IN ('scanned','carried')").fetchone()[0]

    def finished_of(self, ids):
        """Every finished version of the items `ids`."""
        ids = sorted({str(i) for i in ids})
        out = []
        for k in range(0, len(ids), ID_CHUNK):
            chunk = ids[k:k + ID_CHUNK]
            out += self.db.execute(FINISHED + f" AND v.id IN ({','.join('?' * len(chunk))})", chunk).fetchall()
        return out

    def created_of(self, ids):
        """(id, created) of those of the items `ids` whose publication date is known."""
        ids = sorted({str(i) for i in ids})
        out = []
        for k in range(0, len(ids), ID_CHUNK):
            chunk = ids[k:k + ID_CHUNK]
            out += self.db.execute(f"SELECT id, created FROM items WHERE created IS NOT NULL AND id IN "
                                   f"({','.join('?' * len(chunk))})", chunk).fetchall()
        return out

    def finished_counts(self):
        """(items with a finished version, finished versions)."""
        r = self.db.execute("SELECT COUNT(DISTINCT id) items, COUNT(*) versions FROM versions"
                            " WHERE status IN ('scanned','carried')").fetchone()
        return r["items"], r["versions"]

    def get(self, k, default=None):
        r = self.db.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
        return r["v"] if r else default

    def put(self, k, v):
        with self.db:
            self.db.execute("INSERT INTO kv(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))

    def known(self, item_id):
        return self.db.execute("SELECT 1 FROM items WHERE id=?", (item_id,)).fetchone() is not None

    def enqueue(self, it, why, now):
        """Record the item and queue its version unless that version is already here. A change to
        what Supabase holds of the item (title, creator, publication time, links) marks it unsynced;
        a listing that leaves one of them empty keeps the one already known."""
        with self.db:
            self.db.execute(
                "INSERT INTO items(id, title, creator, subs, seen, created) VALUES(?,?,?,?,?,?) ON CONFLICT(id)"
                f" DO UPDATE SET synced=CASE WHEN title IS {KEEP_TITLE} AND creator IS {KEEP_CREATOR}"
                f" AND created IS {KEEP_CREATED} THEN synced ELSE 0 END,"
                f" title={KEEP_TITLE}, creator={KEEP_CREATOR}, created={KEEP_CREATED},"
                " subs=excluded.subs, seen=excluded.seen",
                (it["id"], it["title"], it["creator"], it["subs"], now, it.get("time_created") or None))
            if it.get("links") is not None:
                self.db.execute("UPDATE items SET desc_links=? WHERE id=?",
                                (json.dumps(it["links"], sort_keys=True), it["id"]))
            self._refresh_links(it["id"])
            cur = self.db.execute(
                "INSERT OR IGNORE INTO versions(id, hcontent, time_updated, file_size, why, queued, status)"
                " VALUES(?,?,?,?,?,?, 'queued')",
                (it["id"], it["hcontent"], it["time_updated"], it["file_size"], why, now))
            return cur.rowcount == 1

    def rescan(self, item_id, now):
        """Queue the item's newest finished version again, to be scanned whatever its code. Returns
        its hcontent, or None when the item has no finished version."""
        with self.db:
            row = self.db.execute(
                "SELECT hcontent FROM versions WHERE id=? AND status IN ('scanned','carried')"
                " ORDER BY time_updated DESC, done DESC LIMIT 1", (item_id,)).fetchone()
            if row is None:
                return None
            self.db.execute(
                "UPDATE versions SET status='queued', why='rescan', queued=?, tries=0, error=NULL"
                " WHERE id=? AND hcontent=?", (now, item_id, row["hcontent"]))
            return row["hcontent"]

    def queued(self, limit=None, now=None, retry_after=900):
        """Queued versions, most subscribed first; one that just failed waits retry_after seconds."""
        sql = ("SELECT v.*, i.title, i.subs, i.created, i.creator FROM versions v JOIN items i USING(id) WHERE v.status='queued'"
               " AND (v.tries=0 OR v.done IS NULL OR v.done<=?) ORDER BY i.subs DESC, v.time_updated ASC")
        if limit:
            sql += f" LIMIT {int(limit)}"
        cutoff = (now - retry_after) if now is not None else 2**62
        return self.db.execute(sql, (cutoff,)).fetchall()

    def previous(self, item_id, hcontent, time_updated):
        return self.db.execute(
            "SELECT * FROM versions WHERE id=? AND hcontent<>? AND status IN ('scanned','carried')"
            " AND time_updated<=? ORDER BY time_updated DESC, done DESC LIMIT 1",
            (item_id, hcontent, time_updated)).fetchone()

    def finish(self, item_id, hcontent, status, profile, files, meta, now):
        with self.db:
            self.db.execute(
                "UPDATE versions SET status=?, done=?, error=NULL, profile=?, files=?, meta=?, synced=0"
                " WHERE id=? AND hcontent=?",
                (status, now, json.dumps(profile, sort_keys=True), json.dumps(files, sort_keys=True),
                 json.dumps(meta, sort_keys=True), item_id, hcontent))
            self._refresh_links(item_id)

    def fail(self, item_id, hcontent, error, now, max_tries=3):
        """Count a failed try; the version stays queued until it has failed max_tries times."""
        with self.db:
            self.db.execute(
                "UPDATE versions SET tries=tries+1, error=?, done=?,"
                " status=CASE WHEN tries+1>=? THEN 'failed' ELSE status END WHERE id=? AND hcontent=?",
                (error[:2000], now, max_tries, item_id, hcontent))
            r = self.db.execute("SELECT status FROM versions WHERE id=? AND hcontent=?", (item_id, hcontent)).fetchone()
        return r["status"]

    def event(self, now, item_id, hcontent, kind, detail, rules=None, summary=None, evidence=None):
        with self.db:
            self.db.execute(
                "INSERT INTO events(at, id, hcontent, kind, detail, rules, summary, evidence) VALUES(?,?,?,?,?,?,?,?)",
                (now, item_id, hcontent, kind, json.dumps(detail, sort_keys=True), rules, summary,
                 None if evidence is None else json.dumps(evidence)))

    def events_since(self, since):
        return self.db.execute("SELECT COUNT(*) FROM events WHERE at>=?", (since,)).fetchone()[0]

    def unsynced_event_groups(self, limit):
        """(id, hcontent, kind) of events not yet sent whose version has been, oldest first. Events
        of one version and kind are sent together, so a later one merges with the first's row."""
        return self.db.execute(
            "SELECT DISTINCT e.id, e.hcontent, e.kind FROM events e JOIN versions v USING(id, hcontent)"
            " WHERE e.synced=0 AND v.synced=1 AND v.status IN ('scanned','carried')"
            " ORDER BY e.id, e.hcontent, e.kind LIMIT ?", (limit,)).fetchall()

    def events_of(self, item_id, hcontent, kind):
        """Every event of a version and kind, sent or not, oldest first, with the version's profile
        (for the rule set of an event raised before events kept their own)."""
        return self.db.execute(
            "SELECT e.*, v.profile FROM events e LEFT JOIN versions v USING(id, hcontent)"
            " WHERE e.id=? AND e.hcontent=? AND e.kind=? ORDER BY e.n", (item_id, hcontent, kind)).fetchall()

    def mark_events_synced(self, ns):
        with self.db:
            self.db.executemany("UPDATE events SET synced=1 WHERE n=?", [(n,) for n in ns])

    def unsynced_event_count(self):
        return self.db.execute("SELECT COUNT(*) FROM events WHERE synced=0 AND id<>'selftest'").fetchone()[0]

    def record_run(self, record):
        with self.db:
            return self.db.execute("INSERT INTO runs(record) VALUES(?)", (json.dumps(record, sort_keys=True),)).lastrowid

    def unsynced_runs(self, limit):
        return self.db.execute("SELECT * FROM runs WHERE synced=0 ORDER BY n LIMIT ?", (limit,)).fetchall()

    def unsynced_run_count(self):
        return self.db.execute("SELECT COUNT(*) FROM runs WHERE synced=0").fetchone()[0]

    def mark_runs_synced(self, ns):
        with self.db:
            self.db.executemany("UPDATE runs SET synced=1 WHERE n=?", [(n,) for n in ns])

    def failed_since(self, since):
        return self.db.execute("SELECT COUNT(*) FROM versions WHERE status='failed' AND done>=?",
                               (since,)).fetchone()[0]

    def counts(self):
        return {r["status"]: r["n"] for r in self.db.execute("SELECT status, COUNT(*) n FROM versions GROUP BY status")}

    def newest_done(self, item_id):
        return self.db.execute(
            "SELECT * FROM versions WHERE id=? AND status IN ('scanned','carried')"
            " ORDER BY time_updated DESC, done DESC LIMIT 1", (item_id,)).fetchone()

    def sharing(self, package_id, namespaces):
        """Finished versions whose packageId is package_id or that define any of namespaces, as
        rows for repost.merge."""
        return self.sharing_any([package_id] if package_id else [], namespaces)

    def sharing_any(self, package_ids, namespaces):
        """Finished versions whose packageId is any of package_ids or that define any of
        namespaces, as rows for repost.merge, read in one pass over the versions."""
        rows = self.db.execute(
            "SELECT v.id, v.meta, v.profile, i.title, i.creator, i.created FROM versions v JOIN items i USING(id)"
            " WHERE v.status IN ('scanned','carried') AND (json_extract(v.meta, '$.about.package_id')"
            " IN (SELECT value FROM json_each(?))"
            " OR EXISTS (SELECT 1 FROM json_each(v.profile, '$.ns') WHERE value IN (SELECT value FROM json_each(?))))",
            (json.dumps(sorted({p for p in package_ids if p})), json.dumps(sorted(namespaces or ())))).fetchall()
        out = []
        for r in rows:
            about = (json.loads(r["meta"] or "{}").get("about") or {})
            out.append({"id": r["id"], "title": r["title"], "creator": r["creator"], "created": r["created"],
                        "package_id": about.get("package_id"), "ns": json.loads(r["profile"] or "{}").get("ns") or []})
        return out

    def by_creator(self, creator):
        """The newest finished version of each item the account published, with the item's title,
        publication time and subscribers: rows of id, hcontent, files, title, created, subs."""
        return self.db.execute(
            "SELECT v.id, v.hcontent, v.files, i.title, i.created, i.subs, i.creator FROM versions v JOIN items i USING(id)"
            " WHERE i.creator=? AND v.status IN ('scanned','carried')"
            " AND v.time_updated = (SELECT MAX(time_updated) FROM versions w"
            "   WHERE w.id=v.id AND w.status IN ('scanned','carried'))", (str(creator),)).fetchall()

    def unsynced(self, limit):
        return self.db.execute(
            "SELECT v.*, i.title, i.creator, i.created, i.source_links, i.channel_links FROM versions v"
            " JOIN items i USING(id) WHERE v.status IN ('scanned','carried') AND v.synced=0 ORDER BY v.done LIMIT ?",
            (limit,)).fetchall()

    def creators_due(self, now, max_age, limit):
        """Creators of known items whose name was never read, then those read more than max_age
        seconds before now, longest unread first."""
        return [r[0] for r in self.db.execute(
            "SELECT s.creator FROM (SELECT DISTINCT creator FROM items WHERE creator IS NOT NULL AND creator<>'') s"
            " LEFT JOIN creators c ON c.steamid=s.creator WHERE c.checked IS NULL OR c.checked<?"
            " ORDER BY COALESCE(c.checked, 0), s.creator LIMIT ?", (now - max_age, limit))]

    def set_creators(self, asked, found, now):
        """Record a name lookup: `found` ({steamid: {"name", "profile_url"}}) for the accounts Steam
        returned, of those `asked`. A changed name keeps the one before it in `previous`; an account
        Steam did not return keeps what was known. Every account asked is sent again."""
        with self.db:
            for sid in asked:
                sid = str(sid)
                old = self.db.execute("SELECT * FROM creators WHERE steamid=?", (sid,)).fetchone()
                name, url = (old["name"], old["profile_url"]) if old else (None, None)
                previous = json.loads(old["previous"] or "[]") if old else []
                if sid in found:
                    new = found[sid]
                    if name and new["name"] and new["name"] != name and name not in previous:
                        previous.append(name)
                    name, url = new["name"] or name, new["profile_url"] or url
                self.db.execute(
                    "INSERT INTO creators(steamid, name, profile_url, previous, checked, synced) VALUES(?,?,?,?,?,0)"
                    " ON CONFLICT(steamid) DO UPDATE SET name=excluded.name, profile_url=excluded.profile_url,"
                    " previous=excluded.previous, checked=excluded.checked, synced=0",
                    (sid, name, url, json.dumps(previous), now))

    def creators_of(self, steamids):
        """{steamid: {"name", "previous"}} for those of these accounts whose name is known;
        previous: the names the account had before, oldest first."""
        ids = sorted({str(i) for i in steamids if i})
        out = {}
        for k in range(0, len(ids), ID_CHUNK):
            chunk = ids[k:k + ID_CHUNK]
            out.update({r["steamid"]: {"name": r["name"], "previous": json.loads(r["previous"] or "[]")}
                        for r in self.db.execute(
                f"SELECT steamid, name, previous FROM creators WHERE name IS NOT NULL AND steamid IN"
                f" ({','.join('?' * len(chunk))})", chunk)})
        return out

    def unsynced_creators(self, limit):
        return self.db.execute("SELECT * FROM creators WHERE synced=0 ORDER BY steamid LIMIT ?", (limit,)).fetchall()

    def unsynced_creator_count(self):
        return self.db.execute("SELECT COUNT(*) FROM creators WHERE synced=0").fetchone()[0]

    def mark_creators_synced(self, steamids):
        with self.db:
            self.db.executemany("UPDATE creators SET synced=1 WHERE steamid=?", [(str(i),) for i in steamids])

    def file_size(self, item_id, hcontent):
        """The version's size as Steam's listing gave it, or None when not known here."""
        r = self.db.execute("SELECT file_size FROM versions WHERE id=? AND hcontent=?", (item_id, hcontent)).fetchone()
        return r["file_size"] if r and r["file_size"] else None

    def mark_synced(self, keys, item_ids=()):
        """Mark versions (id, hcontent) and items sent."""
        with self.db:
            self.db.executemany("UPDATE versions SET synced=1 WHERE id=? AND hcontent=?", keys)
            self.db.executemany("UPDATE items SET synced=1 WHERE id=?", [(i,) for i in item_ids])

    def unsynced_items(self, limit):
        """Items not sent since their title, creator or publication time changed, among those with a
        finished version (an item reaches Supabase with its first one)."""
        return self.db.execute(
            "SELECT * FROM items i WHERE i.synced=0 AND EXISTS (SELECT 1 FROM versions v"
            " WHERE v.id=i.id AND v.status IN ('scanned','carried')) ORDER BY CAST(i.id AS INTEGER) LIMIT ?",
            (limit,)).fetchall()

    def unsynced_item_count(self):
        return self.db.execute(
            "SELECT COUNT(*) FROM items i WHERE i.synced=0 AND EXISTS (SELECT 1 FROM versions v"
            " WHERE v.id=i.id AND v.status IN ('scanned','carried'))").fetchone()[0]

    def unsynced_count(self):
        return self.db.execute(
            "SELECT COUNT(*) FROM versions WHERE status IN ('scanned','carried') AND synced=0").fetchone()[0]

    def missing_about(self, limit):
        """Each item's newest finished version, where it was finished before About.xml was read."""
        return self.db.execute(
            "SELECT v.*, i.title FROM versions v JOIN items i USING(id)"
            " WHERE v.status IN ('scanned','carried') AND json_extract(v.meta, '$.about') IS NULL"
            " AND v.time_updated = (SELECT MAX(time_updated) FROM versions w"
            "   WHERE w.id=v.id AND w.status IN ('scanned','carried'))"
            " ORDER BY i.subs DESC LIMIT ?", (limit,)).fetchall()

    def about_without_links(self, limit):
        """Each item's newest finished version whose About.xml was read before its links were."""
        return self.db.execute(f"SELECT v.*, i.title {ABOUT_WITHOUT_LINKS} ORDER BY i.subs DESC LIMIT ?",
                               (limit,)).fetchall()

    def count_about_without_links(self):
        return self.db.execute(f"SELECT COUNT(*) {ABOUT_WITHOUT_LINKS}").fetchone()[0]

    def without_desc_links(self, limit, now):
        """Items with a finished version whose Steam description was never read for links, then
        those Steam left out or returned without a description over a week ago; most subscribed
        first."""
        return [r["id"] for r in self.db.execute(f"SELECT id {WITHOUT_DESC_LINKS} ORDER BY subs DESC LIMIT ?",
                                                 (now - DESC_RETRY_S, limit))]

    def count_without_desc_links(self, now):
        return self.db.execute(f"SELECT COUNT(*) {WITHOUT_DESC_LINKS}", (now - DESC_RETRY_S,)).fetchone()[0]

    def set_desc_links(self, asked, found, now):
        """Record the description links of the items asked about; `found` maps an item to them.
        An item Steam left out or returned without a description is recorded as read with none,
        and asked about again after a week."""
        with self.db:
            for item_id in asked:
                got = found.get(item_id)
                self.db.execute("UPDATE items SET desc_links=?, desc_read=? WHERE id=?",
                                (json.dumps(got, sort_keys=True), now, item_id))
                self._refresh_links(item_id)

    def resend_linked_items(self):
        """Mark every item with links unsent, after a send that had to leave links out."""
        with self.db:
            self.db.execute("UPDATE items SET synced=0 WHERE COALESCE(source_links, '[]')<>'[]'"
                            " OR COALESCE(channel_links, '[]')<>'[]'")

    def set_about(self, item_id, hcontent, about, about_sha1):
        row = self.db.execute("SELECT meta FROM versions WHERE id=? AND hcontent=?", (item_id, hcontent)).fetchone()
        meta = json.loads(row["meta"] or "{}")
        meta["about"], meta["about_sha1"] = about, about_sha1
        with self.db:
            self.db.execute("UPDATE versions SET meta=?, synced=0 WHERE id=? AND hcontent=?",
                            (json.dumps(meta), item_id, hcontent))
            self._refresh_links(item_id)

    def _refresh_links(self, item_id):
        """Set the item's source and channel links from its Steam description and its newest
        finished version's About.xml, and mark it unsynced when they change. Called inside the
        caller's transaction."""
        row = self.db.execute("SELECT desc_links, source_links, channel_links FROM items WHERE id=?",
                              (item_id,)).fetchone()
        if row is None:
            return
        v = self.newest_done(item_id)
        about = (json.loads(v["meta"] or "{}").get("about") or {}) if v else {}
        found = links.merge(json.loads(row["desc_links"] or "null"), about.get("links"))
        src, chan = json.dumps(found["source"]), json.dumps(found["channel"])
        if (src, chan) != (row["source_links"], row["channel_links"]):
            self.db.execute("UPDATE items SET source_links=?, channel_links=?, synced=0 WHERE id=?",
                            (src, chan, item_id))
