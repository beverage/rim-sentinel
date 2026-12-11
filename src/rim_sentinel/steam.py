"""The Workshop listing: which RimWorld items changed, and which version each is now.

IPublishedFileService/QueryFiles with query_type 21 lists items by last update, newest first,
but only roughly: an item can sit a few places out of order. So a poll reads back past its
checkpoint by a margin and stops at the first page that is entirely older than that.

That listing leaves out every item never updated since it was published, which is most new
mods: its newest 300 held none on 2026-12-09, while the newest 300 by publication date held 199.
So a poll also reads query_type 1, by publication date, back to the same floor.

A version is the item's hcontent_file, the id of its depot manifest. A new value is a new
upload, whatever the item's title or change notes say.

The listings name an item's creator only by Steam ID. The name Steam shows for that account comes
from ISteamUser/GetPlayerSummaries, which answers a private profile too.
"""

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from . import links

APPID = 294100
QUERY = "https://api.steampowered.com/IPublishedFileService/QueryFiles/v1/"
DETAILS = "https://api.steampowered.com/IPublishedFileService/GetDetails/v1/"
USER_FILES = "https://api.steampowered.com/IPublishedFileService/GetUserFiles/v1/"
PLAYERS = "https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v2/"
BY_LAST_UPDATE = 21
BY_PUBLICATION = 1
BY_SUBSCRIPTIONS = 9


class SteamError(Exception):
    pass


def http_get(url, timeout=30, tries=4):
    """GET a JSON document. Errors name the failure, never the URL: it carries the key."""
    last = None
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "rim-sentinel"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            last = f"HTTP {e.code}"
            if e.code in (400, 401, 403, 404):
                break
        except (urllib.error.URLError, TimeoutError, ConnectionError, json.JSONDecodeError) as e:
            last = type(e).__name__
        if attempt + 1 < tries:
            time.sleep(min(30, 3 * 2**attempt))
    raise SteamError(f"Steam Web API failed: {last}")


def normalize(d):
    return {
        "id": str(d.get("publishedfileid") or ""),
        "hcontent": str(d.get("hcontent_file") or "0"),
        "title": d.get("title") or "",
        "creator": str(d.get("creator") or ""),
        "time_created": int(d.get("time_created") or 0),
        "time_updated": int(d.get("time_updated") or 0),
        "file_size": int(d.get("file_size") or 0),
        "subs": int(d.get("subscriptions") or 0),
        "file_type": int(d.get("file_type") or 0),
        "banned": bool(d.get("banned")),
        "consumer_appid": int(d.get("consumer_appid") or 0),
        # Source and channel links in the description; None when the record carried no description.
        "links": links.extract(d["file_description"]) if "file_description" in d else None,
    }


def scannable(it):
    """A community item with content: not a collection, not banned, not another game's."""
    return (
        bool(it["id"])
        and it["file_type"] == 0
        and it["hcontent"] not in ("", "0")
        and not it["banned"]
        and it["consumer_appid"] in (0, APPID)
    )


def query(key, query_type, cursor, per_page=100, get=http_get):
    qs = urllib.parse.urlencode({
        "key": key, "appid": APPID, "query_type": query_type, "numperpage": per_page,
        "cursor": cursor, "return_metadata": "true",
    })
    resp = get(f"{QUERY}?{qs}").get("response", {})
    items = [normalize(d) for d in resp.get("publishedfiledetails", []) if d.get("result", 1) == 1]
    return items, resp.get("next_cursor"), resp.get("total")


def recent(key, since, margin=3600, max_pages=60, get=http_get, info=None):
    """Items published or updated at or after since - margin, one record per item (its newest).

    Returns the items and the number of pages read from both listings. With `info`, a dict, also
    sets info["reached"]: the earliest time both listings were read back to. That is the floor,
    unless max_pages ran out first (downtime longer than the pages hold), when it is the oldest
    time on the last page read."""
    floor = since - margin
    out, pages, reached = {}, 0, floor
    for query_type, field in ((BY_LAST_UPDATE, "time_updated"), (BY_PUBLICATION, "time_created")):
        cursor, read, short = "*", 0, True
        items = []
        while read < max_pages:
            items, nxt, _ = query(key, query_type, cursor, get=get)
            read += 1
            if not items:
                short = False
                break
            for it in items:
                if it[field] >= floor:
                    old = out.get(it["id"])
                    if old is None or it["time_updated"] >= old["time_updated"]:
                        out[it["id"]] = it
            if all(it[field] < floor for it in items) or not nxt or nxt == cursor:
                short = False
                break
            cursor = nxt
        if short and items:
            reached = max(reached, min(it[field] for it in items))
        pages += read
    if info is not None:
        info["reached"] = reached
    return list(out.values()), pages


def details(key, ids, get=http_get, chunk=100):
    """The current record of each item, by id; an item Steam does not return is left out."""
    out, ids = {}, sorted({str(i) for i in ids})
    for i in range(0, len(ids), chunk):
        q = {"key": key}
        q.update({f"publishedfileids[{n}]": x for n, x in enumerate(ids[i:i + chunk])})
        resp = get(f"{DETAILS}?{urllib.parse.urlencode(q)}").get("response", {})
        for d in resp.get("publishedfiledetails", []):
            if d.get("result", 1) == 1:
                it = normalize(d)
                out[it["id"]] = it
    return out


def description(key, item_id, get=http_get):
    """An item's full Steam description, or None when Steam does not return the item."""
    q = urllib.parse.urlencode({"key": key, "publishedfileids[0]": str(item_id)})
    for d in get(f"{DETAILS}?{q}").get("response", {}).get("publishedfiledetails", []):
        if d.get("result", 1) == 1:
            return d.get("file_description") or ""
    return None


def top(key, n, get=http_get):
    """The n items with the most current subscribers."""
    out, cursor = {}, "*"
    while len(out) < n:
        items, nxt, _ = query(key, BY_SUBSCRIPTIONS, cursor, per_page=min(100, n), get=get)
        if not items:
            break
        for it in items:
            out.setdefault(it["id"], it)
        if not nxt or nxt == cursor:
            break
        cursor = nxt
    return list(out.values())[:n]


def user_files(key, steamid, get=http_get, per_page=100, max_pages=5):
    """The account's public RimWorld items, scannable ones only. Stops after max_pages pages (500
    items at the default page size)."""
    out = {}
    for page in range(1, max_pages + 1):
        qs = urllib.parse.urlencode({"key": key, "steamid": steamid, "appid": APPID, "page": page,
                                     "numperpage": per_page, "return_metadata": "true"})
        resp = get(f"{USER_FILES}?{qs}").get("response", {})
        found = [normalize(d) for d in resp.get("publishedfiledetails", []) if d.get("result", 1) == 1]
        for it in found:
            if scannable(it):
                out.setdefault(it["id"], it)
        if len(found) < per_page:
            break
    return list(out.values())


def players(key, steamids, get=http_get, chunk=100):
    """{steamid: {"name", "profile_url"}} of each account Steam returns; an id it does not return
    (a deleted account, a malformed id) is left out."""
    out, ids = {}, sorted({str(i) for i in steamids if str(i).isdigit()})
    for i in range(0, len(ids), chunk):
        q = urllib.parse.urlencode({"key": key, "steamids": ",".join(ids[i:i + chunk])})
        for p in get(f"{PLAYERS}?{q}").get("response", {}).get("players", []):
            sid = str(p.get("steamid") or "")
            if sid:
                out[sid] = {"name": p.get("personaname") or None, "profile_url": p.get("profileurl") or None}
    return out
