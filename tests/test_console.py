import json
import math
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

import pytest

from rim_sentinel import console, profile
from rim_sentinel.store import Store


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
    # A fresh item's first version with nothing to report is new, not first seen; with an alert
    # it is an alert, still marked as a new item.
    plain = {**fresh, "capabilities": {"namespace|AMod": "note"}}
    e = console.build_entry(plain, None)
    assert e["new_item"] and e["level"] == "new" and e["events"] == []
    alerting = {**fresh, "capabilities": {"process|System.Diagnostics.Process": "alert"}}
    e = console.build_entry(alerting, None)
    assert e["new_item"] and e["level"] == "alert"
    # Published more than FRESH_S before the upload: first seen.
    late = {**plain, "items": {"title": "A mod", "created_at": "2026-12-02T09:59:59+00:00"}}
    assert console.build_entry(late, None)["level"] == "first"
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

    def scanned(self, start, end=None):
        row = version(wid=9, up="2026-12-09T10:00:00+00:00")
        row["items"] = {"title": "Copy", "created_at": "2026-12-09T09:00:00+00:00", "creator": "thief"}
        row["package_id"], row["namespaces"] = "orig.mod", ["OrigMod"]
        return [row]

    def first_scan(self):
        return console.epoch_of("2026-12-09T10:00:00+00:00")

    def versions_of(self, ids):
        return {}

    def creators_of(self, steamids):
        return {}

    def sharing(self, rows):
        self.asked.append([r["workshop_id"] for r in rows])
        if self.fail:
            raise console.RemoteError(self.fail)
        return [{"id": "7", "title": "Orig", "creator": "author", "created": 1, "package_id": "orig.mod", "ns": []}]

    def counts(self):
        return 1, 1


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


def test_feed_bumps_sequence_only_on_change():
    feed = console.Feed()
    a = console.build_entry(version(h="a"), None)
    assert feed.upsert(a) and not feed.upsert(dict(a))
    assert feed.since(0)["seq"] == 1 and feed.since(1)["entries"] == []
    feed.upsert({**a, "rules": "other"})
    assert [e["seq"] for e in feed.since(1)["entries"]] == [2]


class FakeClient:
    def __init__(self, rows):
        self.all = rows
        self.calls = []

    def rows(self, since):
        # Like Supabase: new rows by arrival (synced_at, when a row has it).
        self.calls.append(("rows", since))
        arrived = lambda r: r.get("synced_at") or r["scanned_at"]
        return [r for r in sorted(self.all, key=arrived) if datetime.fromisoformat(arrived(r)) >= since]

    def scanned(self, start, end=None):
        self.calls.append(("scanned", start, end))
        t = lambda r: console.epoch_of(r["scanned_at"])
        return sorted((r for r in self.all if t(r) >= start and (end is None or t(r) < end)),
                      key=lambda r: r["scanned_at"])

    def first_scan(self):
        return min((console.epoch_of(r["scanned_at"]) for r in self.all), default=None)

    def dates_of(self, ids):
        self.calls.append(("dates_of", tuple(sorted(ids))))
        return {r["workshop_id"]: r["items"]["created_at"] for r in self.all
                if r["workshop_id"] in ids and (r.get("items") or {}).get("created_at")}

    def rows_of(self, ids):
        self.calls.append(("rows_of", tuple(sorted(ids))))
        return [r for r in self.all if r["workshop_id"] in ids]

    def versions_of(self, ids):
        self.calls.append(("versions_of", tuple(sorted(ids))))
        out = {}
        for r in self.all:
            if r["workshop_id"] in ids:
                out.setdefault(r["workshop_id"], []).append(r)
        return out

    def sharing(self, rows):
        return []

    def counts(self):
        return len({r["workshop_id"] for r in self.all}), len(self.all)


def test_poller_reads_history_then_only_overlap():
    rows = [version(h="a", up="2026-12-09T10:00:00+00:00"),
            version(h="b", up="2026-12-09T11:00:00+00:00", caps={"url|example.com": "note"})]
    client, feed = FakeClient(rows), console.Feed()
    p = console.Poller(client, feed)
    assert p.poll_once() == 2
    assert client.calls[0] == ("scanned", 0.0, None)
    e = {x["key"]: x for x in feed.since(0)["entries"]}
    assert e["1:b"]["level"] == "gain" and e["1:a"]["level"] == "first"
    assert feed.status["versions"] == 2 and feed.status["newest_scan"].startswith("2026-12-09T11:00")

    n = len(client.calls)
    assert p.poll_once() == 0
    # The overlap read and a date check for the undated first version, which still has none: no
    # rows read again and no previous-version lookup.
    assert [c[0] for c in client.calls[n:]] == ["rows", "dates_of"] and client.calls[n][1] is not None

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
    feed.set_coverage(covered=0.0, first=feed.known("1:a")["t"])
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
    status, headers, body = get(served, "/api/page?from=0&to=2000000000&live=1")
    data = json.loads(body)
    assert status == 200 and data["rows"][0]["title"] == "<img src=x onerror=alert(1)>"
    assert data["summary"]["versions"] == 1 and data["status"]["covered"] == 0.0
    status, headers, body = get(served, f"/api/feed?from=0&to=2000000000&live=1&after=0&have={data['summary']['id']}")
    data = json.loads(body)
    assert [e["key"] for e in data["changed"]] == ["1:a"] and "summary" not in data
    assert "script-src 'self'" in headers["Content-Security-Policy"]
    status, headers, body = get(served, "/")
    assert status == 200 and b"/app.js" in body
    assert "font-src 'self'" in headers["Content-Security-Policy"]
    for path in ("/app.js", "/app.css", "/theme.js", "/RimWordFont.ttf"):
        assert get(served, path)[0] == 200
    with pytest.raises(urllib.error.HTTPError) as e:
        get(served, "/api/feed", host="rebind.example")
    assert e.value.code == 403
    with pytest.raises(urllib.error.HTTPError) as e:
        get(served, "/../config.py")
    assert e.value.code == 404


# The feed read from the scanner's state file, for running without Supabase.

T0 = 1_765_270_800  # 2025-12-09T09:00:00Z


def finish(store, wid, h, up, done, keys=None, asm=None, ns=None, package_id="a.mod", status="scanned",
           title="A mod", creator="c1", created=None, digest="d1"):
    store.enqueue({"id": str(wid), "title": title, "creator": creator, "subs": 1, "time_created": created,
                   "hcontent": h, "time_updated": up, "file_size": 100}, "update", up)
    prof = {"keys": keys or {}, "asm": asm or [], "rules": profile.RULES, "ns": ns or []}
    meta = {"about": {"package_id": package_id, "name": title, "about_parse": "ok"}, "code_digest": digest,
            "files": 3, "code": 1}
    store.finish(str(wid), h, status, prof, {}, meta, done)


def test_a_publication_date_that_arrives_late_makes_a_first_version_new():
    a = version(wid=1, h="a", up="2026-12-09T10:00:00+00:00")
    x = version(wid=2, h="x", up="2026-12-09T12:00:00+00:00")
    x["items"] = {"title": "Old mod", "created_at": "2026-11-01T00:00:00+00:00"}
    client, feed = FakeClient([a, x]), console.Feed()
    p = console.Poller(client, feed)
    p.poll_once()
    assert feed.known("1:a")["level"] == "first" and feed.known("2:x")["level"] == "first"
    # The date reaches the source once 1:a is past the overlap: only reading it again finds it.
    a["items"] = {"title": "A mod", "created_at": "2026-12-08T00:00:00+00:00"}
    seq, n = feed.since(0)["seq"], len(client.calls)
    assert p.poll_once() == 1
    assert ("dates_of", (1,)) in client.calls[n:] and ("rows_of", (1,)) in client.calls[n:]
    e = feed.known("1:a")
    assert e["new_item"] and e["level"] == "new" and e["seq"] > seq
    # Dated now, it is not checked again.
    n = len(client.calls)
    p.poll_once()
    assert not {"dates_of", "rows_of"} & {c[0] for c in client.calls[n:]}


def test_a_previous_version_that_arrives_late_rebuilds_the_newer_one():
    b = version(h="b", up="2026-12-09T11:00:00+00:00", caps={"url|example.com": "note"})
    other = version(wid=2, h="x", up="2026-12-09T09:00:00+00:00")
    client, feed = FakeClient([b, other]), console.Feed()
    p = console.Poller(client, feed)
    p.poll_once()
    assert feed.known("1:b")["prev"] is None and feed.known("1:b")["level"] == "first"
    # The older upload is scanned last (a retried scan, say): it is 1:b's previous version now.
    client.all.append(version(h="a", up="2026-12-09T10:00:00+00:00", scanned="2026-12-09T12:00:00+00:00"))
    seq = feed.since(0)["seq"]
    assert p.poll_once() == 2
    e = feed.known("1:b")
    assert e["prev"]["hcontent"] == "a" and e["level"] == "gain" and e["seq"] > seq
    assert feed.known("1:a")["prev"] is None and feed.known("2:x")["seq"] <= seq
    # Settled: the next version of the item rebuilds nothing else.
    client.all.append(version(h="c", up="2026-12-09T13:00:00+00:00", caps={"url|example.com": "note"}))
    seq, n = feed.since(0)["seq"], len(client.calls)
    assert p.poll_once() == 1
    assert [x["key"] for x in feed.since(seq)["entries"]] == ["1:c"]
    assert "rows_of" not in [c[0] for c in client.calls[n:]]


def test_a_version_synced_long_after_its_scan_still_reaches_the_feed():
    b = {**version(h="b", up="2026-12-09T11:00:00+00:00"), "synced_at": "2026-12-09T11:05:00+00:00"}
    client, feed = FakeClient([b]), console.Feed()
    p = console.Poller(client, feed)
    p.poll_once()
    client.all.append({**version(wid=2, h="x", up="2026-12-09T12:00:00+00:00"), "synced_at": "2026-12-09T12:01:00+00:00"})
    p.poll_once()
    # Scanned at 10:00 but synced at 12:30, after rim-sentinel was offline: an hour and more behind
    # the latest scan, but read by when it arrived.
    client.all.append({**version(h="a", up="2026-12-09T10:00:00+00:00", caps={"url|example.com": "note"}),
                       "synced_at": "2026-12-09T12:30:00+00:00"})
    p.poll_once()
    assert feed.known("1:a")["level"] == "first"
    assert feed.known("1:b")["prev"]["hcontent"] == "a"
    assert feed.since(0)["status"]["newest_scan"].startswith("2026-12-09T12:00")
    # The next read starts from the latest arrival, not the latest scan.
    p.poll_once()
    since =[c for c in client.calls if c[0] == "rows"][-1][1]
    assert since == datetime.fromisoformat("2026-12-09T12:30:00+00:00") - console.OVERLAP


def test_supabase_reads_new_rows_by_synced_at_and_by_scan_time_without_it():
    def client_answering(probe_error):
        client = console.Client("https://example.supabase.co", "key")
        asked = []

        def get(path):
            asked.append(path)
            if "select=synced_at" in path and probe_error:
                raise console.RemoteError(probe_error)
            return []
        client.get = get
        return client, asked

    since = datetime.fromisoformat("2026-12-10T12:00:00+00:00")
    client, asked = client_answering(None)
    client.rows(since=since)
    client.rows(since=since)
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(asked[-1]).query)
    assert q["synced_at"] == [f"gte.{since.isoformat()}"] and q["order"] == ["synced_at.asc,workshop_id.asc,hcontent.asc"]
    assert sum("select=synced_at" in a for a in asked) == 1  # probed once
    client.scanned(1_765_270_800, 1_765_357_200)
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(asked[-1]).query)
    assert q["scanned_at"] == ["gte.2025-12-09T09:00:00+00:00", "lt.2025-12-10T09:00:00+00:00"]
    assert q["order"] == ["scanned_at.asc,workshop_id.asc,hcontent.asc"]

    client, asked = client_answering('Supabase HTTP 400: {"code":"42703","message":"column versions.synced_at does not exist"}')
    client.rows(since=since)
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(asked[-1]).query)
    assert q["scanned_at"] == [f"gte.{since.isoformat()}"] and "synced_at" not in q

    client, _ = client_answering("Supabase unreachable: TimeoutError")
    with pytest.raises(console.RemoteError):
        client.rows(since=since)
    assert client.arrival is None  # asked again next time


def test_supabase_rows_of_reads_every_version_of_the_items_in_chunks():
    client = console.Client("https://example.supabase.co", "key")
    asked = []
    client.get = lambda path: asked.append(path) or [{"workshop_id": 1, "hcontent": "a"}]
    assert len(client.rows_of(set(range(1, console.ID_CHUNK + 2)))) == 2
    queries = [urllib.parse.parse_qs(urllib.parse.urlsplit(q).query) for q in asked]
    assert [q["select"] for q in queries] == [[console.ROW_COLUMNS]] * 2
    assert queries[1]["workshop_id"] == [f"in.({console.ID_CHUNK + 1})"]


def test_supabase_dates_of_asks_only_for_known_dates():
    client = console.Client("https://example.supabase.co", "key")
    asked = []
    client.get = lambda path: asked.append(path) or [{"workshop_id": 7, "created_at": "2026-12-08T00:00:00+00:00"}]
    assert client.dates_of({7, 8}) == {7: "2026-12-08T00:00:00+00:00"}
    (path,) = asked
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
    assert path.startswith("/rest/v1/items?") and q["select"] == ["workshop_id,created_at"]
    assert q["workshop_id"] == ["in.(7,8)"] and q["created_at"] == ["not.is.null"]


@pytest.fixture
def state(tmp_path):
    path = tmp_path / "state.sqlite"
    s = Store(path)
    finish(s, 1, "a", T0, T0 + 60, keys={"network|System.Net.WebClient": "review"}, asm=["a.dll"])
    finish(s, 1, "b", T0 + 3600, T0 + 3700, asm=["a.dll"], digest="d2",
           keys={"network|System.Net.WebClient": "review", "process|System.Diagnostics.Process": "alert"})
    s.enqueue({"id": "2", "title": "Queued", "creator": "c2", "subs": 1, "hcontent": "q", "time_updated": T0,
               "file_size": 1}, "update", T0)
    finish(s, 3, "f", T0, T0 + 30)
    s.fail("3", "f", "boom", T0 + 40, max_tries=1)
    s.close()
    return path


def test_local_rows_are_the_rows_sync_would_send(state):
    from rim_sentinel.remote import version_payload

    client = console.LocalClient(state)
    client.check()
    rows = client.scanned(0)
    assert [(r["workshop_id"], r["hcontent"]) for r in rows] == [(1, "a"), (1, "b")]
    assert client.first_scan() == T0 + 60
    assert [r["hcontent"] for r in client.scanned(T0 + 60, T0 + 3700)] == ["a"]
    s = Store(state)
    sent = {(v["id"], v["hcontent"]): v for v in s.unsynced(10)}
    s.close()
    for r in rows:
        v = sent[(str(r["workshop_id"]), r["hcontent"])]
        assert {k: r[k] for k in r if k != "items"} == version_payload(v)
        assert r["items"] == {"title": "A mod", "created_at": None, "creator": "c1"}
    since = datetime.fromisoformat("2025-12-09T09:30:00+00:00")
    assert [r["hcontent"] for r in client.rows(since=since)] == ["b"]
    assert client.counts() == (1, 2)
    assert [v["hcontent"] for v in client.versions_of({1, 2, 3})[1]] == ["a", "b"]


def test_the_poller_reads_the_state_file_like_supabase(state):
    feed = console.Feed()
    poller = console.Poller(console.LocalClient(state), feed)
    poller.poll_once()
    out = feed.since(0)
    assert out["status"]["source"] == "local" and out["status"]["versions"] == 2
    by = {e["key"]: e for e in out["entries"]}
    assert by["1:b"]["level"] == "alert" and by["1:b"]["prev"]["hcontent"] == "a" and by["1:b"]["code_changed"]
    assert by["1:a"]["level"] == "first"
    # A version the scanner finishes later reaches the next poll.
    s = Store(state)
    finish(s, 1, "c", T0 + 7200, T0 + 7300, asm=["a.dll", "c.dll"], digest="d3",
           keys={"network|System.Net.WebClient": "review", "process|System.Diagnostics.Process": "alert"})
    s.close()
    poller.poll_once()
    e = feed.known("1:c")
    assert e["prev"]["hcontent"] == "b" and e["events"] == [["new-assembly", ["c.dll"]]]


def test_a_late_publication_date_in_the_state_file_reaches_the_feed(state):
    feed = console.Feed()
    poller = console.Poller(console.LocalClient(state), feed)
    poller.poll_once()
    assert feed.known("1:a")["level"] == "first"
    assert console.LocalClient(state).dates_of({1, 3}) == {}
    db = sqlite3.connect(state)
    with db:
        db.execute("UPDATE items SET created=? WHERE id='1'", (T0 - 3600,))
    db.close()
    assert console.LocalClient(state).dates_of({1, 3}) == {1: console.iso(T0 - 3600)}
    poller.poll_once()
    e = feed.known("1:a")
    # Published an hour before the upload: a new mod, whose review-tier key is a gain.
    assert e["new_item"] and e["level"] == "gain" and e["item_created_at"]


def test_a_local_repost_check_reads_the_state_file(tmp_path):
    path = tmp_path / "state.sqlite"
    s = Store(path)
    finish(s, 7, "o", T0 - 86400 * 90, T0 - 86400 * 90, ns=["OrigMod"], package_id="orig.mod", title="Orig",
           creator="author", created=T0 - 86400 * 100)
    finish(s, 9, "x", T0, T0 + 60, ns=["OrigMod", "HarmonyLib"], package_id="orig.mod", title="Copy",
           creator="thief", created=T0 - 3600)
    s.close()
    feed = console.Feed()
    console.Poller(console.LocalClient(path), feed).poll_once()
    assert feed.known("9:x")["events"] == [["repost", ["namespace|OrigMod|Orig (7)", "package|orig.mod|Orig (7)"]]]


def test_the_state_file_is_only_read(tmp_path, state):
    missing = tmp_path / "nowhere" / "state.sqlite"
    with pytest.raises(console.RemoteError, match="no state file"):
        console.LocalClient(missing).check()
    # A file that goes missing while the console runs fails that poll with the file's path.
    with pytest.raises(console.RemoteError, match="cannot read .*state.sqlite: unable to open"):
        console.LocalClient(missing).scanned(0)
    assert not missing.parent.exists()
    before = state.read_bytes()
    feed = console.Feed()
    console.Poller(console.LocalClient(state), feed).poll_once()
    assert state.read_bytes() == before
    r = Store.reader(state)
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        r.db.execute("DELETE FROM versions")
    r.close()


def test_the_console_reads_supabase_when_set_up_and_the_state_file_otherwise(tmp_path):
    from rim_sentinel import config

    cfg = config.Config(data=tmp_path, api_key=None, dotnet="dotnet", depotdownloader=tmp_path, modscan=tmp_path,
                        known=tmp_path, canary=tmp_path, alert_cmd=None, cap_bytes=0)
    assert isinstance(console.client_for(cfg), console.LocalClient)
    assert console.client_for(cfg).path == tmp_path / "state.sqlite"
    cfg.supabase_url, cfg.supabase_key = "https://x.supabase.co", "k"
    assert isinstance(console.client_for(cfg), console.Client)
    assert isinstance(console.client_for(cfg, local=True), console.LocalClient)


def test_a_supabase_setting_without_the_rest_stops_rather_than_reading_the_state_file(tmp_path):
    from rim_sentinel import config

    cfg = config.Config(data=tmp_path, api_key=None, dotnet="dotnet", depotdownloader=tmp_path, modscan=tmp_path,
                        known=tmp_path, canary=tmp_path, alert_cmd=None, cap_bytes=0,
                        supabase_env=str(tmp_path / "typo.env"))
    with pytest.raises(console.SettingsError, match="typo.env was read"):
        console.client_for(cfg)
    assert isinstance(console.client_for(cfg, local=True), console.LocalClient)
    cfg.supabase_env, cfg.supabase_url = None, "https://x.supabase.co"
    with pytest.raises(console.SettingsError, match="incomplete"):
        console.client_for(cfg)


@pytest.fixture
def no_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("RIM_SENTINEL_ENV", str(tmp_path / "no-env"))
    monkeypatch.setenv("RIM_SENTINEL_DATA", str(tmp_path / "data"))
    for k in ("SUPABASE_URL", "SUPABASE_SECRET_KEY", "SUPABASE_ENV"):
        monkeypatch.setenv(k, "")
    return tmp_path / "data"


def test_the_console_says_why_it_cannot_start(no_settings, tmp_path):
    with pytest.raises(SystemExit) as e:
        console.main([])
    assert str(e.value).startswith("No Supabase settings") and "run rim-sentinel first" in str(e.value)
    assert not no_settings.exists()
    with pytest.raises(SystemExit) as e:
        console.main(["--env", str(tmp_path / "typo.env")])
    assert str(e.value).startswith("Supabase settings are incomplete")
    no_settings.mkdir()
    (no_settings / "state.sqlite").write_bytes(b"not a database")
    with pytest.raises(SystemExit) as e:
        console.main(["--local"])
    assert str(e.value).startswith("cannot read") and "run rim-sentinel first" not in str(e.value)


# Windows, pages and counts: the page shows one time window and loads its rows a page at a time.

H = 3600


def at(t):
    return console.iso_at(t)


def windowed(n=10, start=T0, step=H, **kw):
    """A feed holding n first versions of different mods, one scanned every `step` seconds from
    `start`, whole from `start` on."""
    feed = console.Feed()
    for i in range(n):
        feed.upsert(console.build_entry(version(wid=100 + i, h="v", up=at(start + i * step), **kw), None))
    feed.set_coverage(covered=start, first=start)
    return feed


def walk(feed, view, limit=3):
    rows, cursor, pages = [], None, 0
    while True:
        out = feed.page(view, cursor, limit)
        rows += out["rows"]
        pages += 1
        if not out["more"]:
            return rows, pages, out
        cursor = console.parse_cursor(out["cursor"])


def test_pages_walk_a_window_newest_first_with_no_row_twice_or_missed():
    feed = windowed(10)
    rows, pages, last = walk(feed, console.View(T0, T0 + 10 * H, live=False))
    assert [r["workshop_id"] for r in rows] == list(range(109, 99, -1)) and pages == 4
    assert not last["more"] and not last["waiting"]
    # A fixed window takes its start and leaves its end out; a live one goes on past its end.
    fixed = walk(feed, console.View(T0 + 2 * H, T0 + 5 * H, live=False))[0]
    assert [r["workshop_id"] for r in fixed] == [104, 103, 102]
    live = walk(feed, console.View(T0 + 7 * H, T0 + 8 * H, live=True))[0]
    assert [r["workshop_id"] for r in live] == [109, 108, 107]
    # Ties on scan time keep one order: newest upload, then key.
    tie = console.Feed()
    for wid, up in [(1, at(T0)), (2, at(T0 + 60)), (3, at(T0))]:
        tie.upsert(console.build_entry(version(wid=wid, h="v", up=up, scanned=at(T0 + H)), None))
    tie.set_coverage(covered=T0, first=T0)
    assert [r["key"] for r in walk(tie, console.View(T0, T0 + 2 * H, live=False), limit=1)[0]] == ["2:v", "1:v", "3:v"]


def test_a_tab_and_a_search_narrow_the_rows():
    feed = windowed(6)
    feed.upsert(console.build_entry(version(wid=200, h="b", up=at(T0 + 3 * H), caps={"process|System.Diagnostics.Process": "alert"}),
                                    version(wid=200, h="a", up=at(T0))))
    view = console.View(T0, T0 + 6 * H, live=False, tab="alert")
    assert [r["key"] for r in walk(feed, view)[0]] == ["200:b"]
    view = console.View(T0, T0 + 6 * H, live=False, q="  DIAGNOSTICS process ")
    assert [r["key"] for r in walk(feed, view)[0]] == ["200:b"]
    assert walk(feed, console.View(T0, T0 + 6 * H, live=False, q="nothing like it"))[0] == []


def test_pages_and_counts_reach_only_as_far_back_as_the_feed_is_whole():
    feed = windowed(10)
    feed.set_coverage(covered=T0 + 5 * H)
    view = console.View(T0, T0 + 10 * H, live=False)
    rows, _, last = walk(feed, view)
    # Rows older than the edge are held but not shown, so a page never skips one that loads later.
    assert [r["workshop_id"] for r in rows] == [109, 108, 107, 106, 105] and last["waiting"]
    assert last["covered"] == T0 + 5 * H
    s = feed.summary(view)
    assert s["versions"] == 5 and s["partial"] and s["covered"] == T0 + 5 * H
    # A window that starts at the edge, or before the first scan with the feed whole back to it, waits for nothing.
    assert not feed.page(console.View(T0 + 5 * H, T0 + 10 * H, live=False))["waiting"]
    feed.set_coverage(covered=T0)
    assert not feed.page(console.View(0, T0 + 10 * H))["waiting"]
    assert not console.Feed().summary(console.View(0, T0))["versions"]


def test_the_summary_counts_the_whole_window_by_tab_and_search():
    feed = windowed(4)
    feed.upsert(console.build_entry(version(wid=300, h="b", up=at(T0 + 2 * H), caps={"process|System.Diagnostics.Process": "alert"},
                                            title="Runner"), version(wid=300, h="a", up=at(T0))))
    feed.upsert(console.build_entry(version(wid=300, h="a", up=at(T0)), None))
    feed.upsert(console.build_entry(version(wid=301, h="b", up=at(T0 + 3 * H), caps={"url|example.com": "note"}),
                                    version(wid=301, h="a", up=at(T0 + H))))
    view = console.View(T0, T0 + 4 * H, live=False)
    s = feed.summary(view)
    assert (s["versions"], s["mods"], s["alerts"]) == (7, 6, 1)
    assert s["tabs"] == {"all": 7, "alert": 1, "gain": 1, "new": 0, "first": 5, "quiet": 0}
    assert sum(sum(b[k] for k in console.STACK) for b in s["bins"]) == 7
    assert s["readout"] == [{"tone": "alert", "cls": "process", "n": 1}, {"tone": "gain", "cls": "url", "n": 1}]
    assert [e["key"] for e in s["letters"]] == ["301:b", "300:b"]
    # The tab narrows the totals and the histogram, never the tabs' own counts.
    s = feed.summary(console.View(T0, T0 + 4 * H, live=False, tab="alert"))
    assert (s["tab"], s["versions"], s["mods"], s["tabs"]["all"], s["alerts"]) == ("alert", 1, 1, 7, 1)
    assert [{k: v for k, v in b.items() if v and k != "t"} for b in s["bins"] if b["alert"]] == [{"alert": 1}]
    assert sum(sum(b[k] for k in console.STACK) for b in s["bins"]) == 1
    s = feed.summary(console.View(T0, T0 + 4 * H, live=False, tab="first"))
    assert s["versions"] == 5 and sum(b["first"] for b in s["bins"]) == 5 and not any(b["alert"] for b in s["bins"])
    # The search narrows the counts and the histogram; the alerts, readout and letters stay the window's.
    s = feed.summary(console.View(T0, T0 + 4 * H, live=False, q="runner"))
    assert (s["versions"], s["mods"], s["alerts"], len(s["letters"])) == (1, 1, 1, 2)
    assert s["tabs"]["alert"] == 1 and s["tabs"]["gain"] == 0
    # The same window and feed give the same summary, under the same id; a change gives a new one.
    assert feed.summary(view)["id"] == feed.summary(view)["id"]
    assert feed.summary(view)["id"] != feed.summary(console.View(T0, T0 + 4 * H, live=False, tab="gain"))["id"]
    before = feed.summary(view)["id"]
    feed.upsert(console.build_entry(version(wid=400, h="v", up=at(T0 + H)), None))
    assert feed.summary(view)["id"] != before


def test_the_histogram_picks_bins_by_the_windows_length_on_the_pages_clock():
    feed = windowed(2)
    day = 86400
    assert [feed.summary(console.View(T0, T0 + span, live=False))["slot"] for span in (H, day, 7 * day, 30 * day)] == \
        [300, H, 6 * H, day]
    # Days start at the page's midnight: here 10 hours behind UTC.
    s = feed.summary(console.View(T0, T0 + 30 * day, live=False, tzo=-600))
    assert all((b["t"] - 600 * 60) % day == 0 for b in s["bins"])
    s = feed.summary(console.View(T0, T0 + 2 * H, live=False))
    assert [b["first"] for b in s["bins"] if b["first"]] == [1, 1] and s["bins"][0]["t"] == T0


def test_changes_send_the_rows_above_the_pages_last_row_and_the_keys_it_should_drop():
    feed = windowed(6)
    view = console.View(T0, T0 + 6 * H, live=True)
    first = feed.page(view, None, 3)
    seq, last = first["seq"], console.parse_cursor(first["cursor"])
    feed.upsert(console.build_entry(version(wid=500, h="v", up=at(T0 + 6 * H)), None))  # arrives on top
    feed.upsert({**feed.known("101:v"), "title": "Renamed"})  # changes below the page
    out = feed.changes(view, seq, last)
    assert [e["key"] for e in out["changed"]] == ["500:v"] and out["gone"] == []
    assert {e["key"] for e in feed.changes(view, seq)["changed"]} == {"500:v", "101:v"}
    # Nothing loaded yet and more to come: no changed row is sent.
    assert feed.changes(view, seq, (-math.inf,))["changed"] == []
    # A row the page holds that leaves its tab goes in gone; a row it never saw does not.
    alerts = console.View(T0, T0 + 6 * H, live=True, tab="alert")
    run = console.build_entry(version(wid=600, h="b", up=at(T0 + 2 * H), caps={"process|System.Diagnostics.Process": "alert"}),
                              version(wid=600, h="a", up=at(T0)))
    feed.upsert(run)
    seq = feed.page(alerts)["seq"]
    feed.upsert({**run, "level": "quiet", "events": []})
    feed.upsert(console.build_entry(version(wid=601, h="v", up=at(T0 + 3 * H)), None))
    assert feed.changes(alerts, seq) == {"seq": seq + 2, "changed": [], "gone": ["600:b"]}


def test_the_poller_loads_its_preload_window_then_older_history_a_stretch_at_a_time():
    now = T0 + 5 * 86400
    rows = [{**version(wid=700 + d, h="v", up=at(T0 + d * 86400 + H)), "synced_at": at(now - 60)} for d in range(5)]
    rows[1]["synced_at"] = at(now - 10)  # an old scan that reached the source late
    client, feed = FakeClient(rows), console.Feed()
    p = console.Poller(client, feed, preload=86400, clock=lambda: now)
    p.poll_once()
    assert client.calls[0] == ("scanned", now - 86400, None)
    assert {e["workshop_id"] for e in feed.since(0)["entries"]} == {704}
    assert feed.coverage() == (now - 86400, None, T0 + H) and not p.backfill_once()
    cursor = p.cursor
    # A page asks for all time: the poller reads one stretch per step, newest first, down to the first scan.
    feed.want(0)
    assert feed.status_now()["loading"]
    steps = []
    while p.backfill_once():
        steps.append(feed.coverage()[0])
    assert steps == [now - 2 * 86400, now - 3 * 86400, now - 4 * 86400, T0 + H]
    assert [c[1:] for c in client.calls if c[0] == "scanned"][1:] == list(zip(steps, [now - 86400] + steps[:-1]))
    assert {e["workshop_id"] for e in feed.since(0)["entries"]} == {700, 701, 702, 703, 704}
    assert not feed.status_now()["loading"] and feed.coverage()[0] <= feed.coverage()[2]
    # Rows read from history never move the arrival cursor, even ones that arrived late.
    assert p.cursor == cursor
    # A later, earlier window has nothing older to read.
    feed.want(-1)
    assert not p.backfill_once() and feed.coverage()[0] == -1


def test_the_first_read_with_nothing_in_the_window_reads_arrivals_from_its_start():
    client, feed = FakeClient([version(up="2026-12-01T10:00:00+00:00")]), console.Feed()
    p = console.Poller(client, feed, preload=H, clock=lambda: console.epoch_of("2026-12-09T10:00:00+00:00"))
    p.poll_once()
    assert feed.since(0)["entries"] == [] and p.cursor == console.ts("2026-12-09T09:00:00+00:00")
    p.poll_once()
    assert client.calls[-1] == ("rows", console.ts("2026-12-09T09:00:00+00:00") - console.OVERLAP)


def test_a_request_names_its_window_and_anything_malformed_takes_the_default():
    q = urllib.parse.parse_qs("from=100&to=200&live=0&tab=alert&q=Proc&tzo=-600")
    v = console.View.parse(q, now=1000)
    assert (v.start, v.to, v.live, v.tab, v.q, v.tzo) == (100, 200, False, "alert", "proc", -600)
    v = console.View.parse(urllib.parse.parse_qs("from=x&to=nan&tab=nope&tzo=99999"), now=100000)
    assert (v.start, v.to, v.live, v.tab, v.tzo) == (100000 - 86400, 100000, True, "all", 900)
    assert console.parse_cursor("garbage") is None
    assert console.parse_cursor(console.cursor_text((-5.0, -0.0, "1:a"))) == (-5.0, -0.0, "1:a")
    assert [console.parse_span(s) for s in ("90m", "24h", "7d", "all")] == [5400, 86400, 604800, None]
    for bad in ("0h", "24", "1w", ""):
        with pytest.raises(ValueError):
            console.parse_span(bad)


def test_the_server_pages_a_window_and_sends_only_changes_above_the_page(served):
    q = "from=0&to=2000000000&live=1"
    data = json.loads(get(served, f"/api/page?{q}&limit=1")[2])
    assert len(data["rows"]) == 1 and not data["more"] and data["cursor"]
    after = json.loads(get(served, f"/api/page?{q}&cursor={urllib.parse.quote(data['cursor'])}")[2])
    assert after["rows"] == [] and "summary" not in after
    changes = json.loads(get(served, f"/api/feed?{q}&after=0&upto=top")[2])
    assert changes["changed"] == [] and changes["summary"]["versions"] == 1


def test_the_poller_loads_history_between_polls_and_goes_on_after_a_failed_step():
    now = T0 + 3 * 86400
    rows = [{**version(wid=800 + d, h="v", up=at(T0 + d * 86400 + H)), "synced_at": at(now - 60)} for d in range(3)]

    class Flaky(FakeClient):
        failed = False

        def scanned(self, start, end=None):
            if end is not None and not Flaky.failed:
                Flaky.failed = True
                raise console.RemoteError("Supabase unreachable: TimeoutError")
            return super().scanned(start, end)

    client, feed = Flaky(rows), console.Feed()
    p = console.Poller(client, feed, interval=3600, preload=86400, clock=lambda: now)
    worker = threading.Thread(target=p.run, daemon=True)
    worker.start()
    try:
        deadline = time.monotonic() + 5
        while feed.coverage()[0] is None and time.monotonic() < deadline:
            time.sleep(0.01)
        feed.want(0)
        # The first step fails and the next poll is an hour away: the loop must not wait for it.
        while feed.status_now()["error"] is None and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "unreachable" in feed.status_now()["error"]
        feed.want(-1)  # a page asks again, which wakes the loop
        while feed.status_now()["loading"] and time.monotonic() < deadline:
            time.sleep(0.01)
        assert not feed.status_now()["loading"]
        assert {e["workshop_id"] for e in feed.since(0)["entries"]} == {800, 801, 802}
        assert [c[0] for c in client.calls].count("rows") == 0  # all of it between polls
    finally:
        p.stop.set()
        feed.wake.set()
        worker.join(2)
