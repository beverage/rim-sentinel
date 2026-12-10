import json
import threading
import urllib.error
import urllib.request
from datetime import datetime

import pytest

from rim_sentinel import console, profile


def version(wid=1, h="a", up="2026-12-09T10:00:00+00:00", scanned=None, caps=None, asm=None, rules=None,
            scan="scanned", digest="d1", title="A mod"):
    return {
        "workshop_id": wid, "hcontent": h, "uploaded_at": up, "scanned_at": scanned or up,
        "capabilities": caps or {}, "assemblies": asm or [], "rules": rules or profile.RULES,
        "scan": scan, "code_digest": digest, "package_id": "a.mod", "package_id_raw": "A.Mod",
        "name": title, "author": "someone", "supported_versions": ["1.6"], "dependencies": [],
        "url": None, "about_parse": "ok", "files": 3, "code_files": 1, "items": {"title": title},
    }


def test_previous_is_newest_other_version_uploaded_before():
    cur = version(h="c", up="2026-12-09T12:00:00+00:00")
    older = version(h="a", up="2026-12-09T10:00:00+00:00")
    newer_old = version(h="b", up="2026-12-09T11:00:00+00:00")
    later = version(h="d", up="2026-12-09T13:00:00+00:00")
    assert console.pick_previous(cur, [older, cur, later, newer_old])["hcontent"] == "b"
    assert console.pick_previous(cur, [cur, later]) is None


def test_previous_ties_on_upload_break_on_scan_time():
    cur = version(h="c", up="2026-12-09T12:00:00+00:00")
    x = version(h="a", up="2026-12-09T11:00:00+00:00", scanned="2026-12-09T11:01:00+00:00")
    y = version(h="b", up="2026-12-09T11:00:00+00:00", scanned="2026-12-09T11:05:00+00:00")
    assert console.pick_previous(cur, [y, x])["hcontent"] == "b"


def test_gain_alert_first_quiet_carried():
    prev = version(h="a", caps={"network|System.Net.WebClient": "review"}, asm=["a.dll"])
    gained = version(h="b", up="2026-12-09T11:00:00+00:00", asm=["a.dll", "b.dll"],
                     caps={"network|System.Net.WebClient": "review", "url|example.com": "note"})
    e = console.build_entry(gained, prev)
    assert e["level"] == "gain"
    assert dict(e["events"]) == {"new-host": ["url|example.com"], "new-assembly": ["b.dll"]}
    assert e["prev"]["hcontent"] == "a"

    alert = version(h="c", up="2026-12-09T12:00:00+00:00",
                    caps={"process|System.Diagnostics.Process": "alert"}, asm=["a.dll"])
    e = console.build_entry(alert, prev)
    assert e["level"] == "alert" and e["events"][0] == ["alert", ["process|System.Diagnostics.Process"]]
    assert e["dropped"] == ["network|System.Net.WebClient"]

    first = version(h="a", caps={"network|System.Net.WebClient": "review"})
    assert console.build_entry(first, None)["level"] == "first"
    first_alert = version(h="a", caps={"process|System.Diagnostics.Process": "alert"})
    assert console.build_entry(first_alert, None)["level"] == "alert"

    same = version(h="b", up="2026-12-09T11:00:00+00:00", caps=prev["capabilities"], asm=["a.dll"])
    assert console.build_entry(same, prev)["level"] == "quiet"
    carried = {**same, "scan": "carried"}
    assert console.build_entry(carried, prev)["level"] == "carried"


def test_a_fresh_items_first_version_is_a_gain_and_an_old_ones_is_first():
    caps = {"network|System.Net.Sockets.TcpClient": "review"}
    fresh = version(caps=caps, up="2026-12-09T10:00:00+00:00")
    fresh["items"] = {"title": "A mod", "created_at": "2026-12-06T02:00:00+00:00"}
    e = console.build_entry(fresh, None)
    assert e["new_item"] and e["level"] == "gain" and e["events"] == [["gain", ["network|System.Net.Sockets.TcpClient"]]]
    old = {**fresh, "items": {"title": "A mod", "created_at": "2026-11-01T00:00:00+00:00"}}
    e = console.build_entry(old, None)
    assert not e["new_item"] and e["level"] == "first" and e["events"] == []
    unknown = {**fresh, "items": {"title": "A mod"}}
    assert console.build_entry(unknown, None)["level"] == "first"
    # A later version of a fresh item is compared with its previous version as before.
    later = version(h="b", up="2026-12-09T11:00:00+00:00", caps=caps)
    later["items"] = fresh["items"]
    e = console.build_entry(later, fresh)
    assert not e["new_item"] and e["level"] == "quiet"


def test_a_fresh_first_version_sharing_an_older_items_package_id_is_a_repost():
    row = version(wid=9, up="2026-12-09T10:00:00+00:00")
    row["items"] = {"title": "Copy", "created_at": "2026-12-09T09:00:00+00:00", "creator": "thief"}
    row["package_id"], row["namespaces"] = "orig.mod", ["OrigMod", "HarmonyLib"]
    shared = [{"id": "7", "title": "Orig", "creator": "author", "created": 1_000_000, "package_id": "orig.mod",
               "ns": ["OrigMod"]},
              {"id": "9", "title": "Copy", "creator": "thief", "created": None, "package_id": "orig.mod", "ns": []}]
    e = console.build_entry(row, None, shared)
    assert e["level"] == "gain" and e["events"] == [["repost", ["namespace|OrigMod|Orig (7)", "package|orig.mod|Orig (7)"]]]
    # Not fresh, or not a first version: no repost check.
    old = {**row, "items": {**row["items"], "created_at": "2026-10-01T00:00:00+00:00"}}
    assert console.build_entry(old, None, shared)["events"] == []
    assert console.build_entry(row, version(wid=9, h="z", up="2026-12-09T09:30:00+00:00"), shared)["events"] == []


class SharingClient:
    def __init__(self, fail=None):
        self.fail, self.asked = fail, []

    def rows(self, since=None, newest=None):
        row = version(wid=9, up="2026-12-09T10:00:00+00:00")
        row["items"] = {"title": "Copy", "created_at": "2026-12-09T09:00:00+00:00", "creator": "thief"}
        row["package_id"], row["namespaces"] = "orig.mod", ["OrigMod"]
        return [row]

    def versions_of(self, ids):
        return {}

    def sharing(self, rows):
        self.asked.append([r["workshop_id"] for r in rows])
        if self.fail:
            raise console.RemoteError(self.fail)
        return [{"id": "7", "title": "Orig", "creator": "author", "created": 1, "package_id": "orig.mod", "ns": []}]

    def count(self, table, column):
        return 1


def test_the_poller_checks_fresh_first_versions_and_goes_on_when_the_check_fails():
    feed = console.Feed()
    client = SharingClient()
    console.Poller(client, feed).poll_once()
    assert client.asked == [[9]]
    (entry,) = feed.since(0)["entries"]
    assert entry["events"] == [["repost", ["package|orig.mod|Orig (7)"]]]
    assert feed.since(0)["status"]["warning"] is None

    feed = console.Feed()
    console.Poller(SharingClient(fail="the namespaces column is missing"), feed).poll_once()
    out = feed.since(0)
    assert out["entries"][0]["events"] == [] and out["status"]["error"] is None
    assert out["status"]["warning"] == "repost check is off: the namespaces column is missing"


def test_size_shows_once_the_schema_has_it():
    assert console.build_entry(version(), None)["size"] is None
    assert console.build_entry({**version(), "file_size": 620_345_123}, None)["size"] == 620_345_123


def test_key_unseen_by_older_rules_is_not_a_gain():
    prev = version(h="a", rules="2026-12-09")
    cur = version(h="b", up="2026-12-09T11:00:00+00:00", caps={"network-upload|UploadData": "review"})
    assert console.build_entry(cur, prev)["level"] == "quiet"


def test_feed_bumps_sequence_only_on_change_and_caps():
    feed = console.Feed(cap=2)
    a = console.build_entry(version(h="a"), None)
    assert feed.upsert(a) and not feed.upsert(dict(a))
    assert feed.since(0)["seq"] == 1 and feed.since(1)["entries"] == []
    feed.upsert({**a, "rules": "other"})
    assert [e["seq"] for e in feed.since(1)["entries"]] == [2]
    for i, t in enumerate(["2026-12-09T11:00:00+00:00", "2026-12-09T12:00:00+00:00"]):
        feed.upsert(console.build_entry(version(wid=10 + i, h="x", up=t), None))
    keys = {e["key"] for e in feed.since(0)["entries"]}
    assert keys == {"10:x", "11:x"}


class FakeClient:
    def __init__(self, rows):
        self.all = rows
        self.calls = []

    def rows(self, since=None, newest=None):
        self.calls.append(("rows", since, newest))
        out = sorted(self.all, key=lambda r: r["scanned_at"])
        if since is None:
            return list(reversed(out))[:newest]
        return [r for r in out if datetime.fromisoformat(r["scanned_at"]) >= since]

    def versions_of(self, ids):
        self.calls.append(("versions_of", tuple(sorted(ids))))
        out = {}
        for r in self.all:
            if r["workshop_id"] in ids:
                out.setdefault(r["workshop_id"], []).append(r)
        return out

    def count(self, table, column):
        return len({r["workshop_id"] for r in self.all}) if table == "items" else len(self.all)


def test_poller_reads_backlog_then_only_overlap():
    rows = [version(h="a", up="2026-12-09T10:00:00+00:00"),
            version(h="b", up="2026-12-09T11:00:00+00:00", caps={"url|example.com": "note"})]
    client, feed = FakeClient(rows), console.Feed()
    p = console.Poller(client, feed, backlog=50)
    assert p.poll_once() == 2
    e = {x["key"]: x for x in feed.since(0)["entries"]}
    assert e["1:b"]["level"] == "gain" and e["1:a"]["level"] == "first"
    assert feed.status["versions"] == 2 and feed.status["newest_scan"].startswith("2026-12-09T11:00")

    assert p.poll_once() == 0
    assert client.calls[-1][0] == "rows" and client.calls[-1][1] is not None  # overlap read, no prev lookup

    client.all.append(version(h="c", up="2026-12-09T12:00:00+00:00", caps={"url|example.com": "note"}))
    assert p.poll_once() == 1
    assert feed.since(2)["entries"][0]["key"] == "1:c"


def test_host_check():
    assert console.host_allowed("127.0.0.1:5310", 5310)
    assert console.host_allowed("localhost:5310", 5310)
    assert not console.host_allowed("evil.example:5310", 5310)
    assert not console.host_allowed("127.0.0.1:80", 5310)


@pytest.fixture
def served():
    feed = console.Feed()
    feed.upsert(console.build_entry(version(title="<img src=x onerror=alert(1)>"), None))
    srv = console.ThreadingHTTPServer(("127.0.0.1", 0), None)
    port = srv.server_address[1]
    srv.RequestHandlerClass = console.make_handler(feed, port)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield port
    srv.shutdown()
    srv.server_close()


def get(port, path, host=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"Host": host or f"127.0.0.1:{port}"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, dict(r.headers), r.read()


def test_server_serves_feed_and_page_and_refuses_other_hosts(served):
    status, headers, body = get(served, "/api/feed?after=0")
    data = json.loads(body)
    assert status == 200 and data["entries"][0]["title"] == "<img src=x onerror=alert(1)>"
    assert "script-src 'self'" in headers["Content-Security-Policy"]
    status, headers, body = get(served, "/")
    assert status == 200 and b"/app.js" in body
    for path in ("/app.js", "/app.css", "/theme.js"):
        assert get(served, path)[0] == 200
    with pytest.raises(urllib.error.HTTPError) as e:
        get(served, "/api/feed", host="rebind.example")
    assert e.value.code == 403
    with pytest.raises(urllib.error.HTTPError) as e:
        get(served, "/../config.py")
    assert e.value.code == 404
