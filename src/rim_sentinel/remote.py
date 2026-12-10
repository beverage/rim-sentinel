"""The mods schema in Supabase, through its REST interface.

rim-sentinel pushes every finished version there (item and version rows, never flags) and, when its
local state has no earlier version of an item, as after a data folder in memory is cleared, reads
the item's newest version back from there to compare with. The secret key travels on the `apikey`
header and the schema on the Accept-Profile and Content-Profile headers.
"""

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime

from . import profile

UPSERT = "resolution=merge-duplicates,return=minimal"
NO_SIZE_COLUMN = ("the file_size column is missing: run sql/mods-schema.sql's "
                  "`alter table mods.versions add column` line in the SQL editor")
NO_NAMESPACES_COLUMN = ("the namespaces column is missing: run sql/mods-schema.sql's `alter table mods.versions "
                        "add column if not exists namespaces` line and its index in the SQL editor")
# What a packageId or namespace may hold to go into a filter unquoted: RimWorld's packageIds are
# letters, digits, dots and underscores, and so are ordinary namespaces.
PLAIN = re.compile(r"^[A-Za-z0-9_.]+$")


class RemoteError(Exception):
    pass


def missing_column(e, column):
    """True when Supabase refused a request for want of a versions column (on write, PGRST204; on read, 42703)."""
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

    def check(self):
        """Raise RemoteError with the fix when the schema cannot be read."""
        try:
            self.request("GET", "/rest/v1/versions?select=hcontent&limit=1")
        except RemoteError as e:
            text = str(e)
            if "PGRST106" in text:
                raise RemoteError("the mods schema is not exposed: add `mods` under Data API, Exposed schemas") from None
            if "PGRST205" in text or "42P01" in text:
                raise RemoteError("the mods tables are missing: apply sql/mods-schema.sql in the SQL editor") from None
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
            self.request("POST", "/rest/v1/items?on_conflict=workshop_id", items, UPSERT)
        if versions:
            try:
                self.request("POST", "/rest/v1/versions?on_conflict=workshop_id,hcontent", versions, UPSERT)
            except RemoteError as e:
                if no_size_column(e):
                    raise RemoteError(NO_SIZE_COLUMN) from None
                if missing_column(e, "namespaces"):
                    raise RemoteError(NO_NAMESPACES_COLUMN) from None
                raise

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


def item_payload(item_row, newest, now):
    """An items row: the item as polled, pointing at its newest finished version."""
    return {
        "workshop_id": int(item_row["id"]), "title": item_row["title"] or "", "creator": item_row["creator"] or None,
        "created_at": iso(item_row["created"]), "updated_at": iso(newest["time_updated"]),
        "latest_hcontent": newest["hcontent"], "checked_at": iso(now),
    }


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


def sync(store, remote, now, batch=200, done=None):
    """Send every finished version not yet sent, with its item, then every item whose title,
    creator or publication time changed since it was sent. Returns (versions sent, items sent
    without a version); `done`, a dict, holds the same counts as they grow, for a caller that
    reports them after an error."""
    done = {} if done is None else done
    done.update(versions=0, items=0)
    while True:
        rows = store.unsynced(batch)
        if not rows:
            break
        items = {}
        for v in rows:
            if v["id"] not in items:
                items[v["id"]] = item_payload(v, store.newest_done(v["id"]), now)
        remote.push(list(items.values()), [version_payload(v) for v in rows])
        store.mark_synced([(v["id"], v["hcontent"]) for v in rows], items)
        done["versions"] += len(rows)
    while True:
        rows = store.unsynced_items(batch)
        if not rows:
            return done["versions"], done["items"]
        remote.push([item_payload(i, store.newest_done(i["id"]), now) for i in rows], [])
        store.mark_synced([], [i["id"] for i in rows])
        done["items"] += len(rows)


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
