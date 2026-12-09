"""The mods schema in Supabase, through its REST interface.

rim-sentinel pushes every finished version there (item and version rows, never flags) and, when
its local state has no earlier version of an item, as after a reboot clears /dev/shm, reads the
item's newest version back from there to compare with. The secret key travels on the `apikey`
header and the schema on the Accept-Profile and Content-Profile headers.
"""

import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime

from . import profile

UPSERT = "resolution=merge-duplicates,return=minimal"


class RemoteError(Exception):
    pass


def iso(ts):
    return datetime.fromtimestamp(int(ts), UTC).isoformat() if ts else None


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
            self.request("POST", "/rest/v1/versions?on_conflict=workshop_id,hcontent", versions, UPSERT)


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
        "files": meta.get("files"), "code_files": meta.get("code"), "code_digest": meta.get("code_digest"),
        "capabilities": prof.get("keys") or {}, "assemblies": prof.get("asm") or [],
        "scan": v["status"], "rules": profile.rules_of(prof), "scanned_at": iso(v["done"]),
    }


def sync(store, remote, now, batch=200):
    """Send every finished version not yet sent, with its item. Returns how many were sent."""
    sent = 0
    while True:
        rows = store.unsynced(batch)
        if not rows:
            return sent
        items = {}
        for v in rows:
            if v["id"] not in items:
                items[v["id"]] = item_payload(v, store.newest_done(v["id"]), now)
        remote.push(list(items.values()), [version_payload(v) for v in rows])
        store.mark_synced([(v["id"], v["hcontent"]) for v in rows])
        sent += len(rows)
