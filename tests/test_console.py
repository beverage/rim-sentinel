import json
import sqlite3
import threading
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
        # Like Supabase: the backlog by scan time, later reads by arrival (synced_at, when a row has it).
        self.calls.append(("rows", since, newest))
        if since is None:
            return sorted(self.all, key=lambda r: r["scanned_at"], reverse=True)[:newest]
        arrived = lambda r: r.get("synced_at") or r["scanned_at"]  # noqa: E731
        return [r for r in sorted(self.all, key=arrived) if datetime.fromisoformat(arrived(r)) >= since]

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


def test_poller_reads_backlog_then_only_overlap():
    rows = [version(h="a", up="2026-12-09T10:00:00+00:00"),
            version(h="b", up="2026-12-09T11:00:00+00:00", caps={"url|example.com": "note"})]
    client, feed = FakeClient(rows), console.Feed()
    p = console.Poller(client, feed, backlog=50)
    assert p.poll_once() == 2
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
    client.rows(newest=5)
    assert "scanned_at.desc" in urllib.parse.unquote(asked[-1])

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
    rows = client.rows(newest=10)
    assert [(r["workshop_id"], r["hcontent"]) for r in rows] == [(1, "b"), (1, "a")]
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
        console.LocalClient(missing).rows(newest=1)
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
