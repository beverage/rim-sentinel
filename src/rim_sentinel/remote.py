"""The mods and sentinel schemas in Supabase, through their REST interface.

rim-sentinel pushes every finished version to mods (item and version rows: facts only), and the
Steam name of each item's creator, and, when
its local state has no earlier version of an item, as after a data folder in memory is cleared,
reads the item's newest version back from there to compare with. What it suspects goes to
sentinel: its events, the evidence behind them, and a record of each run, which says what stretch
of Steam's listing it read; a run with no local checkpoint resumes from the newest of those. The
secret key travels on the `apikey` header and the schema on the Accept-Profile and Content-Profile
headers.
"""

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime

from . import events as ev
from . import profile

UPSERT = "resolution=merge-duplicates,return=minimal"
UPSERT_RETURN = "resolution=merge-duplicates,return=representation"
EVENT_KEY = "workshop_id,hcontent,kind,rules"
# A run record's fields, as the runs table names them.
RUN_FIELDS = ("host", "started_at", "ended_at", "outcome", "resumed_from", "covered_from", "covered_to",
              "selftest", "queued", "reconciled", "scanned", "failed", "queue_left", "events", "rules", "build", "note")
NO_SIZE_COLUMN = ("the file_size column is missing: run sql/mods-schema.sql's "
                  "`alter table mods.versions add column` line in the SQL editor")
NO_NAMESPACES_COLUMN = ("the namespaces column is missing: run sql/mods-schema.sql's `alter table mods.versions "
                        "add column if not exists namespaces` line and its index in the SQL editor")
NO_LINK_COLUMNS = ("the items table has no source_links or channel_links column: run sql/mods-schema.sql's "
                   "`alter table mods.items add column if not exists source_links` lines in the SQL editor")
NO_CREATORS_TABLE = ("the creators table is missing: run sql/mods-schema.sql's `create table if not exists "
                     "mods.creators` block and the packages view after it in the SQL editor")
# What a packageId or namespace may hold to go into a filter unquoted: RimWorld's packageIds are
# letters, digits, dots and underscores, and so are ordinary namespaces.
PLAIN = re.compile(r"^[A-Za-z0-9_.]+$")
# Set in local state while items were sent without their links for want of the columns.
LINKS_UNSENT = "links_unsent"


class RemoteError(Exception):
    pass


def missing_column(e, column):
    """True when Supabase refused a request for want of a column (on write, PGRST204; on read, 42703)."""
    text = str(e)
    return column in text and ("PGRST204" in text or "42703" in text)


def no_size_column(e):
    return missing_column(e, "file_size")


def iso(ts):
    return datetime.fromtimestamp(int(ts), UTC).isoformat() if ts else None


def epoch(s):
    return int(datetime.fromisoformat(s).timestamp()) if s else None


class Remote:
    def __init__(self, url, key, schema="mods", timeout=30):
        self.url, self.key, self.schema, self.timeout = url.rstrip("/"), key, schema, timeout

    def request(self, method, path, body=None, prefer=None):
        headers = {"apikey": self.key, "User-Agent": "rim-sentinel", "Accept-Profile": self.schema,
                   "Content-Profile": self.schema}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if prefer:
            headers["Prefer"] = prefer
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            detail = e.read()[:300].decode("utf-8", "replace")
            raise RemoteError(f"Supabase HTTP {e.code}: {detail}") from None
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            raise RemoteError(f"Supabase unreachable: {type(e).__name__}") from None

    def sibling(self, schema):
        """The same project, another schema."""
        return Remote(self.url, self.key, schema=schema, timeout=self.timeout)

    def check(self):
        """Raise RemoteError with the fix when the schema cannot be read."""
        table = "runs" if self.schema == "sentinel" else "versions"
        try:
            self.request("GET", f"/rest/v1/{table}?select=*&limit=1")
        except RemoteError as e:
            text = str(e)
            if "PGRST106" in text:
                raise RemoteError(f"the {self.schema} schema is not exposed: add `{self.schema}` under Data API, "
                                  "Exposed schemas, and press Save") from None
            if "PGRST205" in text or "42P01" in text:
                raise RemoteError(f"the {self.schema} tables are missing: apply sql/{self.schema}-schema.sql in the "
                                  "SQL editor") from None
            raise

    def latest(self, workshop_id, hcontent, before):
        """The item's newest version other than hcontent uploaded at or before `before`, or None."""
        q = urllib.parse.urlencode({
            "workshop_id": f"eq.{int(workshop_id)}", "hcontent": f"neq.{hcontent}",
            "uploaded_at": f"lte.{iso(before)}", "order": "uploaded_at.desc", "limit": "1", "select": "*",
        })
        rows = json.loads(self.request("GET", f"/rest/v1/versions?{q}") or b"[]")
        return rows[0] if rows else None

    def push(self, items, versions):
        if items:
            try:
                self.request("POST", "/rest/v1/items?on_conflict=workshop_id", items, UPSERT)
            except RemoteError as e:
                if missing_column(e, "source_links") or missing_column(e, "channel_links"):
                    raise RemoteError(NO_LINK_COLUMNS) from None
                raise
        if versions:
            try:
                self.request("POST", "/rest/v1/versions?on_conflict=workshop_id,hcontent", versions, UPSERT)
            except RemoteError as e:
                if no_size_column(e):
                    raise RemoteError(NO_SIZE_COLUMN) from None
                if missing_column(e, "namespaces"):
                    raise RemoteError(NO_NAMESPACES_COLUMN) from None
                raise

    def has_link_columns(self):
        """Whether mods.items has source_links and channel_links."""
        try:
            self.request("GET", "/rest/v1/items?select=source_links,channel_links&limit=1")
            return True
        except RemoteError as e:
            if missing_column(e, "source_links") or missing_column(e, "channel_links"):
                return False
            raise

    def push_creators(self, rows):
        if not rows:
            return
        try:
            self.request("POST", "/rest/v1/creators?on_conflict=steamid", rows, UPSERT)
        except RemoteError as e:
            text = str(e)
            if "creators" in text and ("PGRST205" in text or "42P01" in text):
                raise RemoteError(NO_CREATORS_TABLE) from None
            raise

    def creators_of(self, steamids, chunk=100):
        """{steamid: {"name", "previous"}} for those of these accounts whose name is known;
        previous: the names the account had before, oldest first."""
        ids, out = sorted({str(i) for i in steamids if i and str(i).isdigit()}), {}
        for k in range(0, len(ids), chunk):
            q = urllib.parse.urlencode({"select": "steamid,name,previous_names",
                                        "steamid": f"in.({','.join(ids[k:k + chunk])})", "name": "not.is.null"},
                                       safe="(),")
            out.update({r["steamid"]: {"name": r["name"], "previous": r.get("previous_names") or []}
                        for r in json.loads(self.request("GET", f"/rest/v1/creators?{q}") or b"[]")})
        return out

    def sharing(self, package_ids, namespaces, limit=5000):
        """Versions whose packageId is one of package_ids or that define any of namespaces, as rows
        for repost.merge. Values a filter could not hold unquoted are left out of the query."""
        conds = []
        pids = sorted({p for p in package_ids or () if p and PLAIN.match(p)})
        if pids:
            conds.append(f"package_id.in.({','.join(pids)})")
        plain = sorted({n for n in namespaces or () if PLAIN.match(n)})
        if plain:
            conds.append("namespaces.ov.{" + ",".join(plain) + "}")
        if not conds:
            return []
        q = urllib.parse.urlencode({"select": "workshop_id,package_id,namespaces,items(title,creator,created_at)",
                                    "or": f"({','.join(conds)})", "limit": str(limit)}, safe="(),{}")
        try:
            rows = json.loads(self.request("GET", f"/rest/v1/versions?{q}") or b"[]")
        except RemoteError as e:
            if missing_column(e, "namespaces"):
                raise RemoteError(NO_NAMESPACES_COLUMN) from None
            raise
        out = []
        for r in rows:
            it = r.get("items") or {}
            out.append({"id": str(r["workshop_id"]), "title": it.get("title"), "creator": it.get("creator"),
                        "created": epoch(it.get("created_at")), "package_id": r.get("package_id"),
                        "ns": r.get("namespaces") or []})
        return out

    def push_events(self, groups, batch=100):
        """Send merged events (event_rows' output) and replace each one's evidence. Returns the
        local event numbers sent."""
        sent = []
        for k in range(0, len(groups), batch):
            chunk = groups[k:k + batch]
            rows = json.loads(self.request("POST", f"/rest/v1/events?on_conflict={EVENT_KEY}&select=id,{EVENT_KEY}",
                                           [g["row"] for g in chunk], UPSERT_RETURN) or b"[]")
            ids = {(r["workshop_id"], r["hcontent"], r["kind"], r["rules"]): r["id"] for r in rows}
            proof = []
            for g in chunk:
                r = g["row"]
                eid = ids[(r["workshop_id"], r["hcontent"], r["kind"], r["rules"])]
                proof += [{"event_id": eid, "n": n, **e} for n, e in enumerate(g["evidence"])]
            self.request("DELETE", f"/rest/v1/evidence?event_id=in.({','.join(str(i) for i in sorted(ids.values()))})")
            for j in range(0, len(proof), 1000):
                self.request("POST", "/rest/v1/evidence", proof[j:j + 1000], "return=minimal")
            for g in chunk:
                sent += g["ns"]
        return sent

    def push_runs(self, records):
        if records:
            self.request("POST", "/rest/v1/runs", [{f: r.get(f) for f in RUN_FIELDS} for r in records], "return=minimal")

    def last_covered(self):
        """The end of the newest stretch of Steam's listing a run read, as epoch seconds, or None."""
        q = urllib.parse.urlencode({"select": "covered_to", "covered_to": "not.is.null",
                                    "order": "covered_to.desc", "limit": "1"})
        rows = json.loads(self.request("GET", f"/rest/v1/runs?{q}") or b"[]")
        return epoch(rows[0]["covered_to"]) if rows else None

    def latest_versions(self, page=1000):
        """{workshop_id: newest hcontent} for every item in the mods schema."""
        out = {}
        while True:
            q = urllib.parse.urlencode({"select": "workshop_id,latest_hcontent", "order": "workshop_id",
                                        "limit": str(page), "offset": str(len(out))})
            rows = json.loads(self.request("GET", f"/rest/v1/items?{q}") or b"[]")
            out.update({str(r["workshop_id"]): r["latest_hcontent"] for r in rows})
            if len(rows) < page:
                return out

    def sizeless(self, page=1000):
        """Every version with no file_size, as (workshop_id, hcontent) pairs."""
        out = []
        while True:
            q = urllib.parse.urlencode({"select": "workshop_id,hcontent", "file_size": "is.null",
                                        "order": "workshop_id,hcontent", "limit": str(page), "offset": str(len(out))})
            try:
                rows = json.loads(self.request("GET", f"/rest/v1/versions?{q}") or b"[]")
            except RemoteError as e:
                if no_size_column(e):
                    raise RemoteError(NO_SIZE_COLUMN) from None
                raise
            out += [(str(r["workshop_id"]), r["hcontent"]) for r in rows]
            if len(rows) < page:
                return out

    def set_sizes(self, sizes, batch=500):
        """Write file_size on versions already there, from {(workshop_id, hcontent): bytes}. The upsert
        carries only the key and file_size, so it changes no other column."""
        rows = [{"workshop_id": int(i), "hcontent": h, "file_size": n} for (i, h), n in sorted(sizes.items())]
        for k in range(0, len(rows), batch):
            self.request("POST", "/rest/v1/versions?on_conflict=workshop_id,hcontent", rows[k:k + batch], UPSERT)


def previous_from_remote(r):
    """A remote version row in the shape process() compares with."""
    about = {k: r.get(k) for k in ("package_id", "package_id_raw", "name", "author", "supported_versions",
                                     "dependencies", "load_after", "load_before", "url", "about_parse")}
    return {
        "hcontent": r["hcontent"],
        "profile": {"keys": r.get("capabilities") or {}, "asm": r.get("assemblies") or [],
                    "rules": r.get("rules") or profile.FIRST_RULES},
        "code_digest": r.get("code_digest"),
        "about": about if r.get("about_parse") else None,
        "about_sha1": r.get("about_sha1"),
    }


def item_payload(item_row, newest, now, links=True):
    """An items row: the item as polled, pointing at its newest finished version, with (unless
    `links` is false) the source and channel links its Steam description and that version's
    About.xml give."""
    row = {
        "workshop_id": int(item_row["id"]), "title": item_row["title"] or "", "creator": item_row["creator"] or None,
        "created_at": iso(item_row["created"]), "updated_at": iso(newest["time_updated"]),
        "latest_hcontent": newest["hcontent"], "checked_at": iso(now),
    }
    if links:
        row["source_links"] = json.loads(item_row["source_links"] or "[]")
        row["channel_links"] = json.loads(item_row["channel_links"] or "[]")
    return row


def creator_payload(c):
    """A creators row: the account's Steam name when last read, and the names it had before."""
    return {"steamid": c["steamid"], "name": c["name"], "profile_url": c["profile_url"],
            "previous_names": json.loads(c["previous"] or "[]"), "checked_at": iso(c["checked"])}


def version_payload(v):
    meta = json.loads(v["meta"] or "{}")
    prof = json.loads(v["profile"] or "{}")
    about = meta.get("about") or {}
    return {
        "workshop_id": int(v["id"]), "hcontent": v["hcontent"], "uploaded_at": iso(v["time_updated"]),
        "package_id": about.get("package_id"), "package_id_raw": about.get("package_id_raw"),
        "name": about.get("name"), "author": about.get("author"),
        "supported_versions": about.get("supported_versions") or [],
        "dependencies": about.get("dependencies") or [], "load_after": about.get("load_after") or [],
        "load_before": about.get("load_before") or [], "url": about.get("url"),
        "about_sha1": meta.get("about_sha1"), "about_parse": about.get("about_parse"),
        "files": meta.get("files"), "file_size": v["file_size"] or None,
        "code_files": meta.get("code"), "code_digest": meta.get("code_digest"),
        "capabilities": prof.get("keys") or {}, "assemblies": prof.get("asm") or [],
        "namespaces": prof.get("ns") or [],
        "scan": v["status"], "rules": profile.rules_of(prof), "scanned_at": iso(v["done"]),
    }


def event_rows(rows, flagged=None):
    """Merge the local events of one version and kind (store.events_of) into one row per rule
    set, as the sentinel schema keys them: {"row", "evidence", "ns"}. Keys and evidence are
    the union of the events', in order; a bundle event's count is the sum of theirs. An event
    raised before events kept their own rule set, summary and evidence takes the version's rule
    set, a summary written now, and evidence from its findings file under `flagged` (a folder)
    or else from its samples."""
    groups = {}
    for r in rows:
        prof = json.loads(r["profile"] or "{}") if r["profile"] else {}
        rules = r["rules"] or profile.rules_of(prof)
        groups.setdefault(rules, []).append(r)
    out = []
    for rules, rs in groups.items():
        first, kind = rs[0], rs[0]["kind"]
        keys, proof, seen, sent, count = [], [], set(), {}, 0
        for r in rs:
            d = json.loads(r["detail"] or "{}")
            keys += [k for k in d.get("keys") or [] if k not in keys]
            count += d.get("count") or 0
            sent.update({f: d[f] for f in ev.SENT_DETAIL if f in d})
            if r["evidence"] is not None:
                found = json.loads(r["evidence"])
            else:
                found = None
                if flagged is not None:
                    found = ev.evidence_from_flagged(flagged / r["id"] / f"{r['hcontent']}.jsonl", d.get("keys") or [])
                if found is None:
                    found = ev.evidence_from_samples(d.get("samples"), ev.level(kind))
            for e in found:
                mark = (e["key"], e["class"], e["what"], e["location"], e["file"])
                if mark not in seen:
                    seen.add(mark)
                    proof.append(e)
        if kind == "bundle":
            sent["count"] = count
        previous = json.loads(first["detail"] or "{}").get("previous")
        summary = rs[0]["summary"] if len(rs) == 1 and rs[0]["summary"] else ev.summary(kind, keys, previous, sent)
        out.append({"row": {"workshop_id": int(first["id"]), "hcontent": first["hcontent"], "kind": kind,
                            "level": ev.level(kind), "rules": rules, "keys": keys, "summary": summary,
                            "previous_hcontent": previous, "detail": sent, "raised_at": iso(min(r["at"] for r in rs))},
                    "evidence": proof, "ns": [r["n"] for r in rs]})
    return out


def run_payload(record):
    """A local run record (cli.Run) as a runs row."""
    out = {f: record.get(f) for f in RUN_FIELDS}
    for f in ("started_at", "ended_at", "covered_from", "covered_to"):
        out[f] = iso(out[f])
    return out


def sync_sentinel(store, sentinel, done, batch=200, flagged=None):
    """Send every event not yet sent whose version has been, merged with the others of its version
    and kind, then every run record not yet sent."""
    while True:
        groups = store.unsynced_event_groups(batch)
        if not groups:
            break
        merged = []
        for g in groups:
            merged += event_rows(store.events_of(g["id"], g["hcontent"], g["kind"]), flagged)
        store.mark_events_synced(sentinel.push_events(merged))
        done["events"] += len(merged)
    while True:
        rows = store.unsynced_runs(batch)
        if not rows:
            return
        sentinel.push_runs([run_payload(json.loads(r["record"])) for r in rows])
        store.mark_runs_synced([r["n"] for r in rows])
        done["runs"] += len(rows)


def sync(store, remote, now, batch=200, done=None, sentinel=None, flagged=None):
    """Send every finished version not yet sent, with its item, then every item whose title,
    creator or publication time changed since it was sent, then (with `sentinel`) the events and
    run records not yet sent, then the creators' names read since the last send. Names go last so
    a creators table not made yet holds up nothing else. Returns (versions sent, items sent without
    a version); `done`, a dict, holds those counts and the events, runs and creators sent as they
    grow, for a caller that reports them after an error.

    An items table without the link columns holds up nothing: items go without their links and
    done["links_missing"] is set, and once the columns exist every item with links is sent again."""
    done = {} if done is None else done
    done.update(versions=0, items=0, events=0, runs=0, creators=0)
    links = {"ok": True}
    if store.get(LINKS_UNSENT) == "1":
        if remote.has_link_columns():
            store.resend_linked_items()
            store.put(LINKS_UNSENT, 0)
        else:
            links["ok"] = False
            done["links_missing"] = True

    def push(rows, versions):
        items = [item_payload(i, store.newest_done(i["id"]), now, links["ok"]) for i in rows]
        try:
            remote.push(items, versions)
        except RemoteError as e:
            if not links["ok"] or str(e) != NO_LINK_COLUMNS:
                raise
            links["ok"] = False
            done["links_missing"] = True
            store.put(LINKS_UNSENT, 1)
            remote.push([item_payload(i, store.newest_done(i["id"]), now, False) for i in rows], versions)

    while True:
        rows = store.unsynced(batch)
        if not rows:
            break
        items = {}
        for v in rows:
            items.setdefault(v["id"], v)
        push(list(items.values()), [version_payload(v) for v in rows])
        store.mark_synced([(v["id"], v["hcontent"]) for v in rows], items)
        done["versions"] += len(rows)
    while True:
        rows = store.unsynced_items(batch)
        if not rows:
            break
        push(rows, [])
        store.mark_synced([], [i["id"] for i in rows])
        done["items"] += len(rows)
    if sentinel is not None:
        sync_sentinel(store, sentinel, done, batch, flagged)
    while True:
        rows = store.unsynced_creators(batch)
        if not rows:
            break
        remote.push_creators([creator_payload(c) for c in rows])
        store.mark_creators_synced([c["steamid"] for c in rows])
        done["creators"] += len(rows)
    return done["versions"], done["items"]


def backfill_sizes(store, remote, details=None, write=True):
    """Fill file_size for versions sent before it was. A version's size comes from local state,
    which keeps what Steam's listing gave when the version was queued, else from `details`
    (ids -> Steam's current records), which can size only an item's current version.

    Returns (sizes found, where each came from, versions left without one)."""
    missing = remote.sizeless()
    sizes, source = {}, {"local": 0, "steam": 0}
    for k in missing:
        n = store.file_size(*k)
        if n:
            sizes[k], source["local"] = n, source["local"] + 1
    rest = [k for k in missing if k not in sizes]
    if rest and details is not None:
        current = details({i for i, _ in rest})
        for i, h in rest:
            it = current.get(i)
            if it and it["hcontent"] == h and it["file_size"]:
                sizes[(i, h)], source["steam"] = it["file_size"], source["steam"] + 1
    if write and sizes:
        remote.set_sizes(sizes)
    return sizes, source, [k for k in missing if k not in sizes]
