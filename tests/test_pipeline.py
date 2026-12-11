"""The pipeline end to end with DepotDownloader and the scanner faked."""

import hashlib
import io
import json
import time
import zipfile

import pytest

from rim_sentinel import bundle, config, pipeline, report
from rim_sentinel import remote as pipeline_remote
from rim_sentinel.fetch import DepotDownloader, FetchError, LoginRefused
from rim_sentinel.store import Store


def listing(files):
    rows = "\n".join(f"{size:>14} 1 {sha:<40} 0 {path}" for path, size, sha in files)
    return "Content Manifest\n\n          Size Chunks File SHA Flags Name\n" + rows + "\n"


class FakeFetcher:
    def __init__(self):
        self.versions, self.downloads, self.fail_manifest, self.content = {}, [], set(), {}

    def manifest(self, h, work):
        if h in self.fail_manifest:
            raise FetchError("access denied")
        return listing(self.versions[h])

    def download(self, h, paths, dest, work):
        self.downloads.append((h, sorted(paths)))
        for p in paths:
            (dest / p).parent.mkdir(parents=True, exist_ok=True)
            (dest / p).write_bytes(self.content.get(p, b"MZ"))


class FakeScanner:
    def __init__(self):
        self.by_version = {}

    def scan(self, root, out):
        h = root.parent.name.split("_")[1]
        return self.by_version.get(h, [])


@pytest.fixture
def env(tmp_path):
    cfg = config.Config(data=tmp_path, api_key="k", dotnet="dotnet", depotdownloader=tmp_path / "dd",
                        modscan=tmp_path / "ms", known=tmp_path / "known", canary=tmp_path / "c",
                        alert_cmd=None, cap_bytes=10**9, sibling_max=0)
    store = Store(cfg.db)
    yield cfg, store, FakeFetcher(), FakeScanner()
    store.close()


def item(h, t, subs=50, created=1):
    return {"id": "42", "hcontent": h, "title": "Some Mod", "creator": "1", "time_created": created, "time_updated": t,
            "file_size": 10, "subs": subs, "file_type": 0, "banned": False, "consumer_appid": 294100}


def run_one(cfg, store, fetcher, scanner, now):
    row = store.queued(1, now=now)[0]
    return pipeline.process(cfg, store, fetcher, scanner, row, now=now)


NET = {"Tier": "review", "Class": "network", "What": "System.Net.WebClient::UploadData", "Where": "A::B",
       "Context": "https://hooks.example", "File": "Assemblies/Foo.dll"}
SECRET = {"Tier": "alert", "Class": "secrets", "What": "System.Security.Cryptography.ProtectedData::Unprotect",
          "Where": "A::C", "Context": "Local State", "File": "Assemblies/Foo.dll"}


def test_baseline_then_texture_update_then_a_hijack(env):
    cfg, store, fetcher, scanner = env
    dll = ("1.6/Assemblies/Foo.dll", 4096, "a" * 40)
    fetcher.versions = {
        "h1": [dll, ("Textures/a.png", 10, "p" * 40)],
        "h2": [dll, ("Textures/a.png", 10, "q" * 40)],                       # art only
        "h3": [("1.6/Assemblies/Foo.dll", 5000, "b" * 40), ("Textures/a.png", 10, "q" * 40)],
    }
    scanner.by_version = {"h1": [], "h3": [NET, SECRET]}

    store.enqueue(item("h1", 100), "new", 1000)
    assert "baseline" in run_one(cfg, store, fetcher, scanner, 1001)

    store.enqueue(item("h2", 200), "update", 2000)
    assert "code unchanged since h1" in run_one(cfg, store, fetcher, scanner, 2001)
    assert [h for h, _ in fetcher.downloads] == ["h1"]        # the art-only update fetched nothing

    store.enqueue(item("h3", 300), "update", 3000)
    msg = run_one(cfg, store, fetcher, scanner, 3001)
    assert "vs h2" in msg and "alert" in msg and "gain" in msg
    assert fetcher.downloads[-1] == ("h3", ["1.6/Assemblies/Foo.dll"])  # only code, never the png

    kinds = [r["kind"] for r in store.db.execute("SELECT kind FROM events ORDER BY n")]
    assert kinds == ["alert", "gain"]
    alerts = list((cfg.data / "alerts").glob("*.md"))
    assert len(alerts) == 1 and "ProtectedData" in alerts[0].read_text()
    proof = {r["kind"]: json.loads(r["evidence"]) for r in store.db.execute("SELECT kind, evidence FROM events")}
    assert [(e["class"], e["location"], e["file"]) for e in proof["alert"]] == [("secrets", "A::C", "Assemblies/Foo.dll")]
    assert [e["key"] for e in proof["gain"]] == ["network|System.Net.WebClient"]
    summaries = [r["summary"] for r in store.db.execute("SELECT summary FROM events ORDER BY n")]
    assert summaries == [
        ("This update can do something rim-sentinel alerts on: it can read data Windows protects for the user, "
         "such as saved passwords."),
        "This update gained capabilities to review: it uses the network."]
    assert not (cfg.data / "flagged").exists()        # no findings files any more: the events hold the evidence
    assert not (cfg.data / "work" / "42_h3").exists()


def test_a_rescan_reads_carried_code_again_and_reports_what_the_new_rules_raise(env):
    cfg, store, fetcher, scanner = env
    dll = ("1.6/Assemblies/Foo.dll", 4096, "a" * 40)
    fetcher.versions = {"h1": [dll], "h2": [dll]}
    start = {"Tier": "review", "Class": "process", "What": "System.Diagnostics.Process::Start", "Where": "A::Open",
             "Context": None, "File": "1.6/Assemblies/Foo.dll"}
    scanner.by_version = {"h1": [start]}
    store.enqueue(item("h1", 100), "new", 1000)
    run_one(cfg, store, fetcher, scanner, 1001)
    store.enqueue(item("h2", 200), "update", 2000)
    assert "code unchanged" in run_one(cfg, store, fetcher, scanner, 2001)

    # The rules change: the same call is now an alert. A rescan reads h2's code again.
    scanner.by_version = {"h2": [dict(start, Tier="alert")]}
    assert store.rescan("42", 3000) == "h2" and store.rescan("7", 3000) is None
    msg = run_one(cfg, store, fetcher, scanner, 3001)
    assert "vs h1" in msg and "alert" in msg
    assert fetcher.downloads[-1] == ("h2", ["1.6/Assemblies/Foo.dll"])
    alerts = list((cfg.data / "alerts").glob("*.md"))
    assert len(alerts) == 1 and "Process" in alerts[0].read_text()


def test_a_failing_version_waits_and_gives_up_after_three_tries(env):
    cfg, store, fetcher, scanner = env
    fetcher.fail_manifest = {"h1"}
    store.enqueue(item("h1", 100), "new", 1000)
    now = 1001
    for expect in ("queued", "queued", "failed"):
        assert f"({expect})" in run_one(cfg, store, fetcher, scanner, now)
        assert store.queued(1, now=now + 10) == []             # waits before the next try
        now += 1000
    assert store.counts() == {"failed": 1}


def test_digest_lists_events_by_section(env):
    cfg, store, fetcher, scanner = env
    fetcher.versions = {"h1": [], "h2": [("Assemblies/New.dll", 10, "c" * 40)]}
    scanner.by_version = {"h2": [NET]}
    store.enqueue(item("h1", 100), "new", 86400)
    run_one(cfg, store, fetcher, scanner, 86401)
    store.enqueue(item("h2", 200), "update", 86500)
    run_one(cfg, store, fetcher, scanner, 86501)
    text = report.build(store, "1970-01-02")
    assert "## First assembly in an update (1)" in text and "## Gained capabilities (1)" in text
    assert "`network|System.Net.WebClient`" in text and "Scanned 2 (1 first sight" in text


def test_a_refused_login_stops_the_run_and_costs_no_try(env):
    cfg, store, fetcher, scanner = env

    def refuse(h, work):
        raise LoginRefused("RateLimitExceeded")
    fetcher.manifest = refuse
    store.enqueue(item("h1", 100), "new", 1000)
    with pytest.raises(LoginRefused):
        run_one(cfg, store, fetcher, scanner, 1001)
    assert store.queued(1, now=1002)[0]["tries"] == 0


class Done:
    stdout, stderr, returncode = "Unable to login to Steam3: RateLimitExceeded", "", 1


def test_depotdownloader_spaces_logins_and_spots_a_refusal(tmp_path, monkeypatch):
    dd = DepotDownloader("dotnet", "dd.dll", tmp_path, login_gap=5.0)
    clock, slept = [100.0], []
    monkeypatch.setattr("rim_sentinel.fetch.time.monotonic", lambda: clock[0])
    monkeypatch.setattr("rim_sentinel.fetch.time.sleep", lambda s: (slept.append(s), clock.__setitem__(0, clock[0] + s)))
    monkeypatch.setattr(dd, "_call", lambda args, cwd: Done())
    for _ in range(2):
        with pytest.raises(LoginRefused):
            dd._run([], tmp_path)
        clock[0] += 1.0
    assert slept == [4.0]


def test_alert_cmd_gets_every_alert_file(env, tmp_path):
    cfg = env[0]
    seen = tmp_path / "seen.txt"
    cfg.alert_cmd = f"sh -c 'cat \"$0\" >> {seen}'"
    pipeline.raise_alert(cfg, "selftest", "scanner", {}, 5)
    pipeline.raise_alert(cfg, "42", "h9", {"title": "T", "subs": 1, "time_updated": 5, "previous": None,
                                           "keys": ["secrets|X"], "samples": {}}, 6)
    text = seen.read_text()
    assert "self-test failed" in text and "# rim-sentinel alert: T" in text and "`secrets|X`" in text


# --- About.xml, the Supabase fallback and the sync


def about_bytes(pid, versions="<li>1.6</li>"):
    return f"<ModMetaData><packageId>{pid}</packageId><name>N</name><supportedVersions>{versions}</supportedVersions></ModMetaData>".encode()


class AboutFetcher(FakeFetcher):
    """Writes each version's About.xml from `abouts`, and MZ for everything else."""

    def __init__(self):
        super().__init__()
        self.abouts = {}

    def download(self, h, paths, dest, work):
        super().download(h, paths, dest, work)
        for p in paths:
            if p.lower() == "about/about.xml":
                (dest / p).write_bytes(self.abouts[h])


class FakeRemote:
    def __init__(self, rows=()):
        self.rows, self.pushed = list(rows), []

    def latest(self, workshop_id, hcontent, before):
        return next((r for r in self.rows if r["hcontent"] != hcontent), None)

    def push(self, items, versions):
        self.pushed.append((items, versions))


DLL = ("1.6/Assemblies/Foo.dll", 4096, "a" * 40)
PNG = ("Textures/a.png", 10, "p" * 40)


def test_about_is_read_once_and_only_fetched_again_when_it_changes(env):
    cfg, store, _, scanner = env
    fetcher = AboutFetcher()
    fetcher.versions = {
        "h1": [DLL, PNG, ("About/About.xml", 100, "x" * 40)],
        "h2": [DLL, ("Textures/a.png", 10, "q" * 40), ("About/About.xml", 100, "x" * 40)],
        "h3": [DLL, ("Textures/a.png", 10, "q" * 40), ("About/About.xml", 120, "y" * 40)],
    }
    fetcher.abouts = {"h1": about_bytes("Some.Mod"), "h3": about_bytes("Some.Mod", "<li>1.6</li><li>1.7</li>")}

    store.enqueue(item("h1", 100), "new", 1000)
    assert "[some.mod]" in run_one(cfg, store, fetcher, scanner, 1001)
    assert fetcher.downloads == [("h1", ["1.6/Assemblies/Foo.dll", "About/About.xml"])]

    store.enqueue(item("h2", 200), "update", 2000)
    assert "code unchanged since h1" in run_one(cfg, store, fetcher, scanner, 2001)
    assert len(fetcher.downloads) == 1                              # nothing fetched at all

    store.enqueue(item("h3", 300), "update", 3000)
    run_one(cfg, store, fetcher, scanner, 3001)
    assert fetcher.downloads[-1] == ("h3", ["About/About.xml"])     # only the changed About.xml
    meta = json.loads(store.db.execute("SELECT meta FROM versions WHERE hcontent='h3'").fetchone()[0])
    assert meta["about"]["supported_versions"] == ["1.6", "1.7"] and meta["about_sha1"] == "y" * 40


def test_after_a_reboot_the_last_version_comes_from_supabase(env):
    cfg, store, _, scanner = env
    fetcher = AboutFetcher()
    fetcher.versions = {"h2": [DLL, ("About/About.xml", 100, "x" * 40)]}
    fetcher.abouts = {"h2": about_bytes("Some.Mod")}
    digest = pipeline.code_digest({DLL[0]: DLL[2]})
    remote = FakeRemote([{"hcontent": "h1", "code_digest": digest, "capabilities": {"network|X": "review"},
                          "assemblies": ["foo.dll"], "about_parse": "ok", "package_id": "some.mod",
                          "about_sha1": "x" * 40}])
    store.enqueue(item("h2", 200), "update", 2000)
    row = store.queued(1, now=2001)[0]
    msg = pipeline.process(cfg, store, fetcher, scanner, row, now=2001, remote=remote)
    assert "code unchanged since h1 from Supabase" in msg and "[some.mod]" in msg
    # Supabase keeps no links per version, so the unchanged About.xml is read again for them; the code is not.
    assert fetcher.downloads == [("h2", ["About/About.xml"])]
    prof = json.loads(store.db.execute("SELECT profile FROM versions WHERE hcontent='h2'").fetchone()[0])
    assert prof["keys"] == {"network|X": "review"}


def test_sync_sends_items_and_versions_without_subscribers_once(env):
    cfg, store, _, scanner = env
    fetcher = AboutFetcher()
    fetcher.versions = {"h1": [DLL, ("About/About.xml", 100, "x" * 40)], "h2": [DLL, ("About/About.xml", 100, "x" * 40)]}
    fetcher.abouts = {"h1": about_bytes("Some.Mod")}
    store.enqueue(item("h1", 100), "new", 1000)
    run_one(cfg, store, fetcher, scanner, 1001)
    store.enqueue(item("h2", 200), "update", 2000)
    run_one(cfg, store, fetcher, scanner, 2001)

    remote = FakeRemote()
    assert pipeline_remote.sync(store, remote, 3000) == (2, 0)
    items, versions = remote.pushed[0]
    assert items == [{"workshop_id": 42, "title": "Some Mod", "creator": "1", "created_at": "1970-01-01T00:00:01+00:00",
                      "updated_at": "1970-01-01T00:03:20+00:00", "latest_hcontent": "h2",
                      "checked_at": "1970-01-01T00:50:00+00:00", "source_links": [], "channel_links": []}]
    assert [v["hcontent"] for v in versions] == ["h1", "h2"]
    assert all(v["package_id"] == "some.mod" for v in versions)
    assert not any("subs" in k for v in versions for k in v)
    assert pipeline_remote.sync(store, remote, 3001) == (0, 0) and len(remote.pushed) == 1


def test_an_item_whose_details_change_is_sent_again_without_a_new_version(env):
    cfg, store, fetcher, scanner = env
    fetcher.versions = {"h1": [DLL]}
    store.enqueue(item("h1", 100), "new", 1000)
    run_one(cfg, store, fetcher, scanner, 1001)
    other = dict(item("h9", 100), id="43")
    store.enqueue(other, "new", 1000)  # queued, never finished: nothing to send
    remote = FakeRemote()
    assert pipeline_remote.sync(store, remote, 2000) == (1, 0)

    # Seen again with nothing changed, or listed without a publication time: nothing to send.
    store.enqueue(item("h1", 100, subs=99), "update", 2100)
    store.enqueue(item("h1", 100, created=0), "update", 2200)
    store.enqueue(dict(item("h1", 100), title="", creator=""), "update", 2250)
    assert tuple(store.db.execute("SELECT title, creator, created FROM items WHERE id='42'").fetchone()) == \
        ("Some Mod", "1", 1)
    assert pipeline_remote.sync(store, remote, 2300) == (0, 0) and len(remote.pushed) == 1

    # A new title, same version: the item alone goes, once.
    store.enqueue(dict(item("h1", 150), title="Some Mod (fixed)"), "update", 2400)
    assert pipeline_remote.sync(store, remote, 2500) == (0, 1)
    items, versions = remote.pushed[-1]
    assert versions == [] and [(i["workshop_id"], i["title"], i["latest_hcontent"]) for i in items] == \
        [(42, "Some Mod (fixed)", "h1")]
    assert pipeline_remote.sync(store, remote, 2600) == (0, 0) and len(remote.pushed) == 2


def test_an_old_state_file_sends_each_item_once_more(env, tmp_path):
    import sqlite3

    from rim_sentinel import store as store_mod
    old = tmp_path / "old.sqlite"
    db = sqlite3.connect(old)
    db.executescript(store_mod.SCHEMA.replace("created INTEGER,\n    synced INTEGER DEFAULT 0)", "created INTEGER)"))
    db.execute("INSERT INTO items(id, title, creator, subs, seen, created) VALUES('42','Some Mod','1',5,1,7)")
    db.execute("INSERT INTO items(id, title, creator, subs, seen, created) VALUES('43','Queued','1',5,1,7)")
    db.execute("INSERT INTO versions(id, hcontent, time_updated, status, profile, files, meta, done, synced)"
               " VALUES('42','h1',100,'scanned','{}','{}','{}',5,1), ('43','h2',100,'queued',NULL,NULL,NULL,NULL,0)")
    assert "synced" not in {r[1] for r in db.execute("PRAGMA table_info(items)")}
    db.commit()
    db.close()
    s = Store(old)
    assert s.unsynced_item_count() == 1
    remote = FakeRemote()
    assert pipeline_remote.sync(s, remote, 3000) == (0, 1)
    assert [(i["workshop_id"], i["created_at"]) for i in remote.pushed[0][0]] == [(42, "1970-01-01T00:00:07+00:00")]
    assert pipeline_remote.sync(s, remote, 3001) == (0, 0)
    s.close()


def test_a_send_that_stops_on_items_still_counts_the_versions_it_sent(env):
    cfg, store, fetcher, scanner = env
    fetcher.versions = {"h1": [DLL], "h7": [DLL]}
    store.enqueue(item("h1", 100), "new", 1000)
    store.enqueue(dict(item("h7", 100), id="43"), "new", 1000)
    run_one(cfg, store, fetcher, scanner, 1001)
    run_one(cfg, store, fetcher, scanner, 1002)
    pipeline_remote.sync(store, FakeRemote(), 1500)
    store.enqueue(dict(item("h7", 100), id="43", title="Renamed"), "update", 1600)  # item 43: details only
    store.db.execute("UPDATE versions SET synced=0 WHERE id='42'")  # item 42: a version to send

    class ItemsDown(FakeRemote):
        def push(self, items, versions):
            if not versions:
                raise pipeline_remote.RemoteError("HTTP 503")
            super().push(items, versions)

    done = {}
    with pytest.raises(pipeline_remote.RemoteError):
        pipeline_remote.sync(store, ItemsDown(), 2000, done=done)
    assert done == {"versions": 1, "items": 0, "events": 0, "runs": 0, "creators": 0}
    assert store.unsynced_count() == 0 and store.unsynced_item_count() == 1


def test_old_state_gains_the_new_columns_and_about_is_filled_later(env, tmp_path):
    import sqlite3

    from rim_sentinel import store as store_mod
    old = tmp_path / "old.sqlite"
    db = sqlite3.connect(old)
    db.executescript(store_mod.SCHEMA.replace(", created INTEGER,\n    synced INTEGER DEFAULT 0)", ")")
                     .replace(" synced INTEGER DEFAULT 0,", ""))
    db.execute("INSERT INTO items(id, title, creator, subs, seen) VALUES('42','Some Mod','1',5,1)")
    db.execute("INSERT INTO versions(id, hcontent, time_updated, status, profile, files, meta, done)"
               " VALUES('42','h1',100,'scanned','{}','{}','{\"files\": 3}',5)")
    db.commit()
    db.close()
    s = Store(old)
    assert [r["hcontent"] for r in s.missing_about(10)] == ["h1"]
    fetcher = AboutFetcher()
    fetcher.versions = {"h1": [DLL, ("About/About.xml", 100, "x" * 40)]}
    fetcher.abouts = {"h1": about_bytes("Some.Mod")}
    assert "some.mod" in pipeline.fill_about(env[0], s, fetcher, s.missing_about(10)[0])
    assert s.missing_about(10) == [] and s.unsynced_count() == 1
    s.close()


def sha1(b):
    return hashlib.sha1(b).hexdigest()


class FakePyPI:
    """PyPI holding one wheel, foo 1.0, until it goes down."""

    def __init__(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("foo/__init__.py", b"x = 1")
            z.writestr("foo-1.0.dist-info/METADATA", b"Name: foo")
        self.wheel, self.down, self.calls = buf.getvalue(), False, 0

    def __call__(self, url):
        self.calls += 1
        if self.down:
            raise bundle.Unreachable(f"{url}: URLError")
        if url == "https://pypi.org/pypi/foo/1.0/json":
            return json.dumps({"urls": [{"filename": "foo-1.0-py3-none-any.whl", "url": "https://files/foo.whl",
                                         "packagetype": "bdist_wheel",
                                         "digests": {"sha256": hashlib.sha256(self.wheel).hexdigest()}}]}).encode()
        if url == "https://files/foo.whl":
            return self.wheel
        raise AssertionError(f"unexpected fetch {url}")


PY = {"Tier": "alert", "Class": "bundled-interpreter", "What": "Python interpreter", "File": "rt/python312.dll"}
SITE = "rt/Lib/site-packages"


def test_a_bundled_python_is_checked_on_every_scanned_update_and_alerts_only_on_what_is_new(env, monkeypatch):
    cfg, store, fetcher, scanner = env
    pypi = FakePyPI()
    monkeypatch.setattr(bundle, "get_bytes", pypi)
    clean = [("rt/python312.dll", 4096, "d" * 40), (f"{SITE}/foo/__init__.py", 5, sha1(b"x = 1")),
             (f"{SITE}/foo-1.0.dist-info/METADATA", 9, sha1(b"Name: foo"))]
    tampered = [clean[0], (f"{SITE}/foo/__init__.py", 9, sha1(b"steal()"), ), clean[2],
                (f"{SITE}/zz.pth", 12, sha1(b"import evil")), (f"{SITE}/foo/__pycache__/__init__.cpython-312.pyc", 20, "c" * 40)]
    fetcher.content[f"{SITE}/foo/__pycache__/__init__.cpython-312.pyc"] = b"\xcb\r\r\n\x01\x00\x00\x00" + bytes(12)
    fetcher.versions = {
        "h1": clean,
        "h2": tampered,
        "h3": [("rt/python312.dll", 4096, "e" * 40), *tampered[1:]],                  # same bundle, new dll
        "h4": [*tampered, (f"{SITE}/foo/new.py", 3, sha1(b"new"))],                    # PyPI down
    }
    scanner.by_version = {h: [PY] for h in fetcher.versions}

    def run(h, t):
        store.enqueue(item(h, t), "update", t)
        return run_one(cfg, store, fetcher, scanner, t + 1)

    msg = run("h1", 100)
    assert "bundle: 2 identical, 0 differ, 0 from no upstream archive, interpreter not compared: 1 of its files" in msg
    assert "alert" in msg.split("bundle:")[0]
    (first,) = (cfg.data / "alerts").glob("*.md")
    assert "A second alert follows" in first.read_text() and not first.name.endswith("-bundle.md")

    msg = run("h2", 200)
    assert "3 new since the last check: alert" in msg
    text = next(p for p in (cfg.data / "alerts").glob("*-bundle.md")).read_text()
    assert "differs from upstream: rt/Lib/site-packages/foo/__init__.py" in text
    assert "startup file from no upstream archive: rt/Lib/site-packages/zz.pth" in text
    assert "cache that runs without checking its .py" in text and "version h1" in text

    assert "new since" not in run("h3", 300)                    # nothing new in the bundle
    # PyPI is down: foo is not compared, so foo/new.py, which no archive holds, is not reported yet.
    pypi.down = True
    msg = run("h4", 400)
    assert "upstream not all reached; a later run tries again" in msg and "new since" not in msg
    assert (cfg.data / "bundles" / "pending" / "42.json").exists()
    assert "retry 1" in pipeline.retry_bundles(cfg, store, time.time() + 60)[0]   # still down
    pypi.down = False
    (line,) = pipeline.retry_bundles(cfg, store, time.time() + 60)
    assert "42 h4 bundle retry 2" in line and "1 new since the last check: alert" in line  # foo/new.py only
    assert not (cfg.data / "bundles" / "pending" / "42.json").exists()
    assert pipeline.retry_bundles(cfg, store, time.time() + 60) == []
    kinds = [r["kind"] for r in store.db.execute("SELECT kind FROM events ORDER BY n")]
    assert kinds == ["alert", "bundle", "bundle"]
    last = max((cfg.data / "alerts").glob("*.md")).read_text()
    assert "from no upstream archive: rt/Lib/site-packages/foo/new.py" in last and "version h3" in last
    assert "## Bundled Python (1)" in report.build(store, "1970-01-01")      # the retry ran at the real time
    assert json.loads((cfg.data / "bundles" / "42_h4.json").read_text())["runtimes"][0]["differ"] == [f"{SITE}/foo/__init__.py"]


def test_a_bundle_check_fetches_nothing_past_the_run_and_is_left_after_its_tries(env, monkeypatch):
    cfg, store, fetcher, scanner = env
    pypi = FakePyPI()
    monkeypatch.setattr(bundle, "get_bytes", pypi)
    fetcher.versions = {"h1": [("rt/python312.dll", 4096, "d" * 40), (f"{SITE}/foo/__init__.py", 5, sha1(b"x = 1")),
                               (f"{SITE}/foo-1.0.dist-info/METADATA", 9, sha1(b"Name: foo"))]}
    scanner.by_version = {"h1": [PY]}
    store.enqueue(item("h1", 100), "new", 1000)
    row = store.queued(1, now=1001)[0]
    msg = pipeline.process(cfg, store, fetcher, scanner, row, now=1001, until=time.time() - 1)
    assert "upstream not all reached; a later run tries again" in msg and pypi.calls == 0
    assert pipeline.retry_bundles(cfg, store, time.time() - 1) == []          # no time left: not tried
    monkeypatch.setattr(pipeline, "BUNDLE_TRIES", 2)
    pypi.down = True
    (line,) = pipeline.retry_bundles(cfg, store, time.time() + 60)
    assert "upstream not all reached; given up after 2 tries" in line
    assert list((cfg.data / "bundles" / "pending").iterdir()) == []
    (ev,) = store.db.execute("SELECT detail FROM events WHERE kind='bundle-unchecked'").fetchall()
    assert "foo 1.0: not checked" in ev["detail"]
    day = time.strftime("%Y-%m-%d", time.gmtime())
    assert "## Bundled Python not compared (1)" in report.build(store, day)

    (cfg.data / "bundles" / "pending" / "7.json").write_text("{not json")
    assert "dropped, not readable" in pipeline.retry_bundles(cfg, store, time.time() + 60)[0]


def test_a_broken_bundle_check_does_not_cost_the_scan(env, monkeypatch):
    cfg, store, fetcher, scanner = env
    fetcher.versions = {"h1": [("rt/python312.dll", 4096, "d" * 40)]}
    scanner.by_version = {"h1": [PY]}

    def broken(*a, **k):
        raise RuntimeError("bug")

    monkeypatch.setattr(bundle, "check", broken)
    store.enqueue(item("h1", 100), "new", 1000)
    assert "bundle: failed: RuntimeError: bug" in run_one(cfg, store, fetcher, scanner, 1001)
    assert store.db.execute("SELECT status FROM versions").fetchone()[0] == "scanned"


def test_no_bundle_check_without_a_python_interpreter_or_when_turned_off(env, monkeypatch):
    cfg, store, fetcher, scanner = env
    monkeypatch.setattr(bundle, "check", lambda *a, **k: pytest.fail("checked"))
    fetcher.versions = {"h1": [("1.6/Assemblies/Foo.dll", 4096, "a" * 40)], "h2": [("rt/python312.dll", 4096, "d" * 40)]}
    scanner.by_version = {"h1": [NET], "h2": [PY]}
    store.enqueue(item("h1", 100), "new", 1000)
    assert "bundle" not in run_one(cfg, store, fetcher, scanner, 1001)
    cfg.bundle_min = 0
    store.enqueue(item("h2", 200), "update", 2000)
    assert "bundle" not in run_one(cfg, store, fetcher, scanner, 2001)


def test_a_version_that_gains_python_and_fails_the_bundle_check_keeps_both_alerts(env, monkeypatch):
    cfg, store, fetcher, scanner = env
    monkeypatch.setattr(bundle, "get_bytes", FakePyPI())
    fetcher.versions = {"h1": [("rt/python312.dll", 4096, "d" * 40), (f"{SITE}/zz.pth", 12, sha1(b"import evil"))]}
    scanner.by_version = {"h1": [PY]}
    store.enqueue(item("h1", 100), "new", 1000)
    assert "1 new since the last check: alert" in run_one(cfg, store, fetcher, scanner, 1001)
    names = sorted(p.name for p in (cfg.data / "alerts").glob("*.md"))
    assert names == ["19700101T001641Z-42-bundle.md", "19700101T001641Z-42.md"]


def test_a_check_that_fails_after_comparing_costs_neither_the_scan_nor_the_run(env, monkeypatch):
    cfg, store, fetcher, scanner = env
    monkeypatch.setattr(bundle, "get_bytes", FakePyPI())
    fetcher.versions = {h: [("rt/python312.dll", 4096, "d" * 40), (f"{SITE}/zz.pth", 12, sha1(b"import evil" + h.encode()))]
                        for h in ("h1", "h2")}
    scanner.by_version = {"h1": [PY], "h2": [PY]}

    real = pipeline.raise_alert

    def no_disk(cfg_, item_id, h, detail, now, evidence=None):
        if detail.get("kind") == "bundle":
            raise OSError("No space left on device")
        return real(cfg_, item_id, h, detail, now, evidence)

    # The bundle alert cannot be written: the version stays recorded, and the item's record is
    # left alone, so the next check raises the alert again.
    monkeypatch.setattr(pipeline, "raise_alert", no_disk)
    store.enqueue(item("h1", 100), "new", 1000)
    msg = run_one(cfg, store, fetcher, scanner, 1001)
    assert "bundle: failed: OSError: No space left on device; a later run tries again" in msg
    assert store.db.execute("SELECT status FROM versions").fetchone()[0] == "scanned"
    assert not (cfg.data / "bundles" / "42.last.json").exists()
    monkeypatch.setattr(pipeline, "raise_alert", real)
    (line,) = pipeline.retry_bundles(cfg, store, time.time() + 60)
    assert "42 h1 bundle retry 1" in line and "1 new since the last check: alert" in line
    assert not list((cfg.data / "bundles").rglob("*.tmp")) and not list((cfg.data / "bundles" / "pending").iterdir())

    # A check that fails every time is dropped after its tries, with an event, not retried forever.
    monkeypatch.setattr(pipeline, "BUNDLE_TRIES", 2)
    monkeypatch.setattr(bundle, "check", lambda *a, **k: 1 / 0)
    assert store.rescan("42", 2000) == "h1"
    assert "a later run tries again" in run_one(cfg, store, fetcher, scanner, 2001)
    (line,) = pipeline.retry_bundles(cfg, store, time.time() + 60)
    assert "failed: ZeroDivisionError" in line and "given up after 2 tries" in line
    assert pipeline.retry_bundles(cfg, store, time.time() + 60) == []
    (ev,) = store.db.execute("SELECT detail FROM events WHERE kind='bundle-unchecked'").fetchall()
    assert "ZeroDivisionError" in ev["detail"]
    monkeypatch.undo()
    monkeypatch.setattr(bundle, "get_bytes", FakePyPI())

    # A record of another shape is replaced, not tripped over on every later check.
    (cfg.data / "bundles" / "42.last.json").write_text('{"problems": []}')
    store.enqueue(item("h2", 300), "update", 3000)
    assert "1 new since the last check: alert" in run_one(cfg, store, fetcher, scanner, 3001)
    assert json.loads((cfg.data / "bundles" / "42.last.json").read_text())["base"] == "h2"


def test_the_check_runs_after_the_download_is_removed_and_counts_caches_it_could_not_read(env, monkeypatch):
    cfg, store, fetcher, scanner = env
    monkeypatch.setattr(bundle, "get_bytes", FakePyPI())
    cached, capped = f"{SITE}/foo/__pycache__/a.cpython-312.pyc", f"{SITE}/foo/__pycache__/b.cpython-312.pyc"
    fetcher.content[cached] = b"\xcb\r\r\n\x01\x00\x00\x00" + bytes(12)
    fetcher.versions = {"h1": [("rt/python312.dll", 4096, "d" * 40), (f"{SITE}/foo/__init__.py", 5, sha1(b"x = 1")),
                               (f"{SITE}/foo-1.0.dist-info/METADATA", 9, sha1(b"Name: foo")),
                               (f"{SITE}/foo/a.py", 1, sha1(b"a")), (f"{SITE}/foo/b.py", 1, sha1(b"b")),
                               (cached, 20, "c" * 40), (capped, 30, "e" * 40)]}
    cfg.cap_bytes = 4096 + 9 + 5 + 1 + 1 + 20                             # b.cpython-312.pyc is left out
    scanner.by_version = {"h1": [PY]}
    real, seen = bundle.check, []

    def check(files, **kw):
        seen.append((cfg.data / "work" / "42_h1").exists())
        return real(files, **kw)

    monkeypatch.setattr(bundle, "check", check)
    store.enqueue(item("h1", 100), "new", 1000)
    msg = run_one(cfg, store, fetcher, scanner, 1001)
    assert seen == [False]
    assert "1 .pyc caches not read (left out by the size cap)" in msg
    assert "cache that runs without checking its .py: " + cached in max((cfg.data / "alerts").glob("*-bundle.md")).read_text()


def test_the_first_alert_promises_no_bundle_check_while_it_is_off(env):
    cfg, store, fetcher, scanner = env
    cfg.bundle_min = 0
    fetcher.versions = {"h1": [("rt/python312.dll", 4096, "d" * 40)]}
    scanner.by_version = {"h1": [PY]}
    store.enqueue(item("h1", 100), "new", 1000)
    run_one(cfg, store, fetcher, scanner, 1001)
    (alert,) = (cfg.data / "alerts").glob("*.md")
    assert "Python interpreter" in alert.read_text() and "second alert" not in alert.read_text()


def zip_of(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


class ListingScanner:
    """Lists what it was handed and, as mod-scan does, alerts on a Python runtime by name."""

    def __init__(self):
        self.seen = []

    def scan(self, root, out):
        files = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
        self.seen.append(files)
        return [{"Tier": "alert", "Class": "bundled-interpreter", "What": "Python interpreter", "Where": None,
                 "Context": "native Windows", "File": p} for p in files if p.endswith("python311.dll")]


def test_a_zip_is_fetched_with_the_code_and_scanned_inside(env):
    cfg, store, fetcher, _ = env
    cfg.archive_bytes = 10**6
    scanner = ListingScanner()
    dll = ("1.6/Assemblies/Foo.dll", 4096, "a" * 40)
    assets = zip_of([("Textures/a.png.dds.split", b"x"), ("bake.manifest", b"m")])
    plain = zip_of([("Server/Server.dll", b"MZ"), ("README.txt", b"hi")])
    packed = zip_of([("Server/Server.dll", b"MZ"), ("_engine/python311.dll", b"MZ"), ("../up.ps1", b"x")])
    big = ("Big.zip", 2 * 10**6, "b" * 40)
    fetcher.versions = {
        "h1": [dll, ("Assets.zip", len(assets), "y" * 40), ("Hosting/Host.zip", len(plain), "z" * 40), big],
        "h2": [dll, ("Assets.zip", len(assets), "y" * 40), ("Hosting/Host.zip", len(plain), "z" * 40), big,
               ("Textures/a.png", 10, "p" * 40)],
        "h3": [dll, ("Assets.zip", len(assets), "y" * 40), ("Hosting/Host.zip", len(packed), "w" * 40), big],
    }
    fetcher.content = {"Assets.zip": assets, "Hosting/Host.zip": plain}

    # An item published long before this upload: its first version reports alerts only.
    store.enqueue(item("h1", 10**7, created=1), "new", 1000)
    msg = run_one(cfg, store, fetcher, scanner, 1001)
    assert "baseline" in msg and "no change" in msg and "1 code files and 2 zips" in msg
    # The zips come with the code; the one past ARCHIVE_MB does not.
    assert fetcher.downloads[-1] == ("h1", ["1.6/Assemblies/Foo.dll", "Assets.zip", "Hosting/Host.zip"])
    assert scanner.seen[-1] == ["1.6/Assemblies/Foo.dll", "About/About.xml", "Hosting/Host.zip/Server/Server.dll"]
    v = store.db.execute("SELECT meta, files FROM versions WHERE hcontent = 'h1'").fetchone()
    meta = json.loads(v["meta"])
    assert meta["code"] == 1 and meta["zips"] == 2 and meta["capped"] == ["Big.zip"]
    assert meta["archives"]["Assets.zip"] == {"entries": 2, "written": 0, "bytes": 0, "capped": []}
    assert set(json.loads(v["files"])) == {"1.6/Assemblies/Foo.dll", "Assets.zip", "Hosting/Host.zip"}

    # Art only: neither the code nor a zip changed, so nothing is fetched.
    store.enqueue(item("h2", 10**7 + 100), "update", 2000)
    assert "code unchanged since h1" in run_one(cfg, store, fetcher, scanner, 2001)
    assert [h for h, _ in fetcher.downloads] == ["h1"]

    # Only the zip changed, and now it carries a Python runtime and an entry that climbs out.
    fetcher.content["Hosting/Host.zip"] = packed
    store.enqueue(item("h3", 10**7 + 200), "update", 3000)
    msg = run_one(cfg, store, fetcher, scanner, 3001)
    assert "vs h2" in msg and "alert" in msg
    assert "Hosting/Host.zip/_engine/python311.dll" in scanner.seen[-1]
    assert "Hosting/Host.zip/up.ps1" in scanner.seen[-1]
    detail = json.loads(store.db.execute("SELECT detail FROM events WHERE kind = 'alert'").fetchone()["detail"])
    assert detail["keys"] == ["bundled-interpreter|Python interpreter|python311.dll"]
    flagged = [e for r in store.db.execute("SELECT evidence FROM events") for e in json.loads(r["evidence"])]
    assert {(f["class"], f["file"]) for f in flagged} == {
        ("bundled-interpreter", "Hosting/Host.zip/_engine/python311.dll"), ("archive", "Hosting/Host.zip/up.ps1")}
    # Big.zip, past ARCHIVE_MB, has been a review key since h1: not gained here, so no evidence.
    # The entry that climbs out is a review-tier gain.
    kinds = [r["kind"] for r in store.db.execute("SELECT kind FROM events ORDER BY n")]
    assert kinds == ["alert", "gain"]


def test_a_fresh_item_reports_review_keys_on_its_first_version_and_an_old_one_does_not(env):
    # A miner uploaded as a new mod: only a review-tier socket call, no previous version.
    cfg, store, fetcher, scanner = env
    dll = ("1.6/Assemblies/Foo.dll", 4096, "a" * 40)
    fetcher.versions = {"h1": [dll], "h2": [dll]}
    sock = {"Tier": "review", "Class": "network", "What": "System.Net.Sockets.TcpClient::.ctor", "Where": "A::Run",
            "Context": None, "File": "1.6/Assemblies/Foo.dll"}
    scanner.by_version = {"h1": [sock], "h2": [sock]}
    day = 86400

    store.enqueue(item("h1", 10 * day + 3 * day, created=10 * day), "new", 1000)
    msg = run_one(cfg, store, fetcher, scanner, 1001)
    assert "baseline" in msg and "gain 1" in msg
    ev = store.db.execute("SELECT kind, detail FROM events").fetchall()
    assert [e["kind"] for e in ev] == ["gain"]
    assert json.loads(ev[0]["detail"])["keys"] == ["network|System.Net.Sockets.TcpClient"]
    assert json.loads(store.db.execute("SELECT meta FROM versions WHERE hcontent='h1'").fetchone()["meta"])["new_item"]

    # The same code as the first version rim-sentinel sees of an item published 8 days before.
    store.db.execute("DELETE FROM versions")
    store.db.execute("DELETE FROM events")
    store.db.commit()
    store.enqueue(item("h2", 10 * day + 8 * day, created=10 * day), "new", 2000)
    msg = run_one(cfg, store, fetcher, scanner, 2001)
    assert "baseline" in msg and "no change" in msg
    assert store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0


def test_a_fresh_item_carrying_an_older_items_package_id_and_namespaces_is_a_repost(env):
    cfg, store, fetcher, scanner = env
    day = 86400
    dll = ("1.6/Assemblies/Mod.dll", 4096, "a" * 40)
    about = ("About/About.xml", 100, "x" * 40)
    fetcher.versions = {"o1": [dll, about], "r1": [dll, about], "s1": [dll, about]}
    fetcher.content = {"About/About.xml": b"<ModMetaData><name>Orig</name><packageId>Orig.Mod</packageId></ModMetaData>"}
    ns = [{"Tier": "note", "Class": "namespace", "What": n, "Where": None, "Context": None,
           "File": "1.6/Assemblies/Mod.dll"} for n in ("OrigMod", "HarmonyLib")]
    scanner.by_version = {"o1": ns, "r1": ns, "s1": ns}

    def mod(i, h, creator, created, t):
        return {"id": i, "hcontent": h, "title": f"Mod {i}", "creator": creator, "time_created": created,
                "time_updated": t, "file_size": 10, "subs": 5, "file_type": 0, "banned": False, "consumer_appid": 294100}

    store.enqueue(mod("7", "o1", "author", 10 * day, 11 * day), "new", 1000)       # the original, long ago
    assert "baseline" in run_one(cfg, store, fetcher, scanner, 1001)
    v = json.loads(store.db.execute("SELECT profile FROM versions WHERE hcontent='o1'").fetchone()["profile"])
    assert v["ns"] == ["HarmonyLib", "OrigMod"] and v["keys"] == {}

    store.enqueue(mod("9", "r1", "thief", 100 * day, 100 * day + 60), "new", 2000)  # someone else's, published now
    msg = run_one(cfg, store, fetcher, scanner, 2001)
    assert "repost 2" in msg
    ev = store.db.execute("SELECT kind, detail FROM events").fetchall()
    assert [e["kind"] for e in ev] == ["repost"]
    assert json.loads(ev[0]["detail"])["keys"] == ["namespace|OrigMod|Mod 7 (7)", "package|orig.mod|Mod 7 (7)"]
    text = report.build(store, "1970-01-01")                             # events at 2001 s
    assert "## Another author's package ID or namespaces (1)" in text and "`package|orig.mod|Mod 7 (7)`" in text

    store.enqueue(mod("11", "s1", "author", 100 * day, 100 * day + 60), "new", 3000)  # the original's author again
    assert "no change" in run_one(cfg, store, fetcher, scanner, 3001)
    assert store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


def test_a_python_in_a_zip_is_checked_against_python_org_by_its_dlls_version(env, monkeypatch):
    from test_bundle import EMBED_URL, PYORG_DLL, FakePythonOrg
    cfg, store, fetcher, scanner = env
    cfg.archive_bytes = 10**6
    up = FakePythonOrg()
    down = [True]

    def get(url):
        if down[0]:
            raise bundle.Unreachable(f"{url}: URLError")
        return up(url)

    monkeypatch.setattr(bundle, "get_bytes", get)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("_engine/python311.dll", PYORG_DLL)
        z.writestr("_engine/_ssl.pyd", b"ssl")
        z.writestr("_engine/VCRUNTIME140.dll", b"crt")
        z.writestr("_engine/ucrtbase.dll", b"MZ ucrt")
    host = buf.getvalue()
    fetcher.versions = {"h1": [("1.6/Assemblies/Foo.dll", 4096, "a" * 40), ("Hosting/Host.zip", len(host), "z" * 40)]}
    fetcher.content = {"Hosting/Host.zip": host}
    scanner.by_version = {"h1": [dict(PY, File="Hosting/Host.zip/_engine/python311.dll")]}

    store.enqueue(item("h1", 100), "new", 100)
    msg = run_one(cfg, store, fetcher, scanner, 101)
    # python.org is down: the check waits, keeping the version it read from the dll.
    assert "upstream not all reached; a later run tries again" in msg
    saved = json.loads((cfg.data / "bundles" / "pending" / "42.json").read_text())
    assert saved["versions"] == {"Hosting/Host.zip/_engine/python311.dll": "3.11.0"}
    down[0] = False
    (line,) = pipeline.retry_bundles(cfg, store, time.time() + 60)
    assert "3 identical, 0 differ, 1 from no upstream archive" in line and "1 new since the last check: alert" in line
    assert EMBED_URL in up.calls
    text = max((cfg.data / "alerts").glob("*-bundle.md")).read_text()
    assert "from no upstream archive: Hosting/Host.zip/_engine/ucrtbase.dll" in text


def test_a_fresh_item_that_ships_its_creators_older_files_reports_them_apart_from_its_gains(env, monkeypatch):
    # An author splits a frozen build off a mod rim-sentinel never scanned: the native files are the
    # old item's, byte for byte; the main assembly is rebuilt and keeps its alert and its own gain.
    cfg, store, fetcher, scanner = env
    cfg.sibling_max = 2
    day = 86400
    core, wrap = ("1.6/Native/Core.dll", 9000, "a" * 40), ("1.6/Assemblies/Wrap.dll", 4000, "c" * 40)
    main_old, main_new = ("1.6/1.1.1/Assemblies/Main.dll", 5000, "d" * 40), ("1.6/Assemblies/Main.dll", 5000, "e" * 40)
    fetcher.versions = {
        "m1": [("1.6/1.1.1/Native/Core.dll", 9000, "a" * 40), ("1.6/1.1.1/Assemblies/Wrap.dll", 4000, "c" * 40),
               main_old, ("Textures/a.png", 10, "p" * 40)],
        "f1": [core, wrap, main_new],
        "f2": [core, wrap],
        "x1": [core, wrap],
        "u1": [("Assemblies/Furniture.dll", 3000, "f" * 40)],
    }
    asked = []
    real = fetcher.manifest
    fetcher.manifest = lambda h, work: (asked.append(h), real(h, work))[1]
    native = {"Tier": "review", "Class": "native-binary", "What": "native Windows binary", "Where": None,
              "Context": None, "File": "1.6/Native/Core.dll"}
    pinv = {"Tier": "review", "Class": "native", "What": "P/Invoke Core!csmGetVersion", "Where": "W::V",
            "Context": None, "File": "1.6/Assemblies/Wrap.dll"}
    k32 = {"Tier": "review", "Class": "native", "What": "P/Invoke kernel32!LoadLibraryW", "Where": "M::L",
           "Context": None, "File": "1.6/Assemblies/Main.dll"}
    proc = {"Tier": "alert", "Class": "process", "What": "System.Diagnostics.Process::Start", "Where": "M::Open",
            "Context": None, "File": "1.6/Assemblies/Main.dll"}
    scanner.by_version = {"f1": [native, pinv, k32, proc], "f2": [native, pinv], "x1": [native, pinv]}
    listed = []

    def user_files(key, steamid):
        listed.append(steamid)
        main = {"id": "2", "hcontent": "m1", "title": "Crow Folk - Ashes Below", "creator": "zy",
                "time_created": 10 * day, "time_updated": 90 * day, "subs": 38000}
        other = {"id": "3", "hcontent": "u1", "title": "Light Furniture", "creator": "zy",
                 "time_created": 5 * day, "time_updated": 80 * day, "subs": 60000}
        return [main, other] if steamid == "zy" else []
    monkeypatch.setattr(pipeline.steam, "user_files", user_files)

    def mod(i, h, creator, title, created):
        return {"id": i, "hcontent": h, "title": title, "creator": creator, "time_created": created,
                "time_updated": created + 60, "file_size": 10, "subs": 0, "file_type": 0, "banned": False,
                "consumer_appid": 294100}

    store.enqueue(mod("9", "f1", "zy", "(1.6 Frozen)Crow Folk - Ashes Below", 100 * day), "new", 1000)
    msg = run_one(cfg, store, fetcher, scanner, 1001)
    assert "alert 1" in msg and "gain 1" in msg and "creator-files 2" in msg
    # Most alike first; the rebuilt Main.dll's key keeps the search going to the cap (2).
    assert asked == ["f1", "m1", "u1"]
    ev = {e["kind"]: json.loads(e["detail"]) for e in store.db.execute("SELECT kind, detail FROM events")}
    assert ev["gain"]["keys"] == ["native|P/Invoke kernel32"]
    assert ev["creator-files"]["keys"] == ["native-binary|native Windows binary|core.dll", "native|P/Invoke core"]
    assert ev["creator-files"]["items"] == [{"id": "2", "title": "Crow Folk - Ashes Below", "files": 2}]
    assert ev["alert"]["keys"] == ["process|System.Diagnostics.Process"] and "creator_files" not in ev["alert"]
    meta = json.loads(store.db.execute("SELECT meta FROM versions WHERE hcontent='f1'").fetchone()["meta"])
    assert meta["creator_files"]["keys"]["native|P/Invoke core"] == ["Crow Folk - Ashes Below (2)"]
    text = report.build(store, "1970-01-01")
    assert "## Files from the creator's own items (1)" in text and "shares 2 files with Crow Folk" in text
    assert "`native|P/Invoke core` (also in Crow Folk - Ashes Below (2))" in text

    # A second new item by the same author reads the cached manifest: no further login.
    store.enqueue(mod("10", "f2", "zy", "Crow Folk Extras", 100 * day), "new", 2000)
    msg = run_one(cfg, store, fetcher, scanner, 2001)
    assert "creator-files 2" in msg and "gain" not in msg and asked == ["f1", "m1", "u1", "f2"]

    # The same files from another account are that account's gains.
    store.enqueue(mod("11", "x1", "thief", "Crow Folk - Ashes Below", 100 * day), "new", 3000)
    msg = run_one(cfg, store, fetcher, scanner, 3001)
    assert "gain 2" in msg and "creator-files" not in msg


def test_a_creators_item_in_local_state_costs_no_login_and_matched_alerts_stay_alerts(env, monkeypatch):
    cfg, store, fetcher, scanner = env       # sibling_max 0: no Steam listing, local state only
    day = 86400
    dll = ("Assemblies/Tool.dll", 4000, "a" * 40)
    fetcher.versions = {"o1": [dll], "n1": [("1.6/Assemblies/Tool.dll", 4000, "a" * 40)]}
    proc = {"Tier": "alert", "Class": "process", "What": "System.Diagnostics.Process::Start", "Where": "T::Run",
            "Context": None}
    scanner.by_version = {"o1": [dict(proc, File="Assemblies/Tool.dll")],
                          "n1": [dict(proc, File="1.6/Assemblies/Tool.dll")]}
    monkeypatch.setattr(pipeline.steam, "user_files", lambda *a: pytest.fail("no listing while sibling_max is 0"))

    def mod(i, h, created):
        return {"id": i, "hcontent": h, "title": "Tool", "creator": "me", "time_created": created,
                "time_updated": created + 60, "file_size": 10, "subs": 0, "file_type": 0, "banned": False,
                "consumer_appid": 294100}

    store.enqueue(mod("1", "o1", 10 * day), "new", 1000)
    run_one(cfg, store, fetcher, scanner, 1001)
    store.enqueue(mod("2", "n1", 100 * day), "new", 2000)
    msg = run_one(cfg, store, fetcher, scanner, 2001)
    assert "alert 1" in msg and "creator-files 1" in msg
    rows = store.db.execute("SELECT kind, detail FROM events WHERE id='2'").fetchall()
    ev = {e["kind"]: json.loads(e["detail"]) for e in rows}
    assert ev["alert"]["creator_files"] == {"process|System.Diagnostics.Process": ["Tool (1)"]}
    alert = min((cfg.data / "alerts").glob("*-2.md")).read_text()
    assert "byte for byte in the creator's older item Tool (1)" in alert


def test_a_base_library_is_read_from_the_download_and_compared_on_a_later_retry(env, monkeypatch):
    import importlib.util
    import marshal
    import sys

    from test_bundle import PYORG_DLL, SOURCE_URL, STDLIB, FakeSourceOrg
    cfg, store, fetcher, scanner = env
    cfg.archive_bytes = 10**6
    up, down = FakeSourceOrg(), [True]

    def get(url):
        if down[0]:
            raise bundle.Unreachable(f"{url}: URLError")
        return up(url)

    monkeypatch.setattr(bundle, "get_bytes", get)
    monkeypatch.setattr(bundle.UvCompiler, "__call__", lambda self, version, timeout: (sys.executable, "3.11.0"))
    lib = io.BytesIO()
    with zipfile.ZipFile(lib, "w") as z:
        for rel, src in STDLIB.items():
            if not rel.startswith("test/"):
                code = compile(src, rel, "exec", dont_inherit=True)
                z.writestr(rel[:-3] + ".pyc", importlib.util.MAGIC_NUMBER + bytes(12) + marshal.dumps(code))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("_engine/python311.dll", PYORG_DLL)
        z.writestr("_engine/_ssl.pyd", b"ssl")
        z.writestr("_engine/VCRUNTIME140.dll", b"crt")
        z.writestr("_engine/base_library.zip", lib.getvalue())
    host = buf.getvalue()
    fetcher.versions = {"h1": [("1.6/Assemblies/Foo.dll", 4096, "a" * 40), ("Hosting/Host.zip", len(host), "z" * 40)]}
    fetcher.content = {"Hosting/Host.zip": host}
    scanner.by_version = {"h1": [dict(PY, File="Hosting/Host.zip/_engine/python311.dll")]}

    store.enqueue(item("h1", 100), "new", 100)
    assert "a later run tries again" in run_one(cfg, store, fetcher, scanner, 101)
    saved = json.loads((cfg.data / "bundles" / "pending" / "42.json").read_text())
    (mods,) = [v["modules"] for v in saved["libraries"].values()]
    assert sorted(mods) == ["encodings/__init__.pyc", "encodings/ascii.pyc", "os.pyc"]
    down[0] = False
    (line,) = pipeline.retry_bundles(cfg, store, time.time() + 60)
    assert "4 identical, 0 differ, 0 from no upstream archive" in line and "alert" not in line
    assert SOURCE_URL in up.calls


IDENTITY = {"Tier": "review", "Class": "identity-send", "What": "Steam ID: Steamworks.SteamUser::GetSteamID, sent by X",
            "Where": "A.Sender", "Context": None, "File": "Assemblies/Foo.dll"}


def test_a_gained_identity_send_says_what_the_mods_own_text_tells_the_player(env, monkeypatch):
    cfg, store, _, scanner = env
    fetcher = AboutFetcher()
    about = ("<ModMetaData><packageId>Some.Mod</packageId><name>N</name>"
             "<description>Adds furniture.</description></ModMetaData>").encode()
    fetcher.versions = {"h1": [DLL, ("About/About.xml", 100, "x" * 40)],
                        "h2": [("1.6/Assemblies/Foo.dll", 5000, "b" * 40), ("About/About.xml", 100, "x" * 40)]}
    fetcher.abouts = {"h1": about, "h2": about}
    scanner.by_version = {"h1": [], "h2": [IDENTITY]}
    asked = []
    monkeypatch.setattr(pipeline.steam, "description", lambda key, item_id, get=None: asked.append(item_id) or "Fancy chairs.")

    store.enqueue(item("h1", 100), "new", 1000)
    run_one(cfg, store, fetcher, scanner, 1001)
    store.enqueue(item("h2", 200), "update", 2000)
    run_one(cfg, store, fetcher, scanner, 2001)

    # The unchanged About.xml rides with the new code, for its description.
    assert fetcher.downloads[-1] == ("h2", ["1.6/Assemblies/Foo.dll", "About/About.xml"])
    assert asked == ["42"]
    row = store.db.execute("SELECT detail, summary FROM events WHERE kind='gain'").fetchone()
    assert json.loads(row["detail"])["disclosure"] == {"steam": [], "about": []}
    assert row["summary"].endswith("Neither its Steam description nor its About.xml description "
                                   "mentions collecting or sending data.")


def test_a_steam_failure_leaves_the_disclosure_unread_and_the_event_goes_out(env, monkeypatch):
    cfg, store, fetcher, scanner = env
    fetcher.versions = {"h1": [DLL]}
    scanner.by_version = {"h1": [IDENTITY]}

    def down(key, item_id, get=None):
        raise OSError("steam down")
    monkeypatch.setattr(pipeline.steam, "description", down)
    store.enqueue(item("h1", 100), "new", 1000)
    run_one(cfg, store, fetcher, scanner, 1001)
    row = store.db.execute("SELECT detail, summary FROM events WHERE kind='gain'").fetchone()
    assert json.loads(row["detail"])["disclosure"] == {"steam": None, "about": None}
    assert row["summary"].endswith("The Steam description and the About.xml description could not be read.")


def test_an_items_links_come_from_its_description_and_newest_about_and_a_change_is_sent(env):
    cfg, store, _, scanner = env
    fetcher = AboutFetcher()
    fetcher.versions = {"h1": [DLL, ("About/About.xml", 100, "x" * 40)], "h2": [DLL, ("About/About.xml", 100, "y" * 40)]}
    fetcher.abouts = {
        "h1": (b"<ModMetaData><packageId>Some.Mod</packageId><url>https://github.com/owner/mod</url>"
               b"<description>Chat: https://discord.gg/Old</description></ModMetaData>"),
        "h2": (b"<ModMetaData><packageId>Some.Mod</packageId><url>https://github.com/owner/mod</url>"
               b"<description>Chat: https://discord.gg/New</description></ModMetaData>"),
    }
    first = dict(item("h1", 100), links={"source": ["https://gitlab.com/owner/mod"], "channel": []})
    store.enqueue(first, "new", 1000)
    run_one(cfg, store, fetcher, scanner, 1001)
    remote = FakeRemote()
    pipeline_remote.sync(store, remote, 1500)
    (sent,) = remote.pushed[0][0]
    assert sent["source_links"] == ["https://gitlab.com/owner/mod", "https://github.com/owner/mod"]
    assert sent["channel_links"] == ["https://discord.gg/Old"]

    # A listing without the description keeps the links it gave before; the new About.xml replaces the old one's.
    store.enqueue(dict(item("h2", 200), links=None), "update", 2000)
    run_one(cfg, store, fetcher, scanner, 2001)
    pipeline_remote.sync(store, remote, 2500)
    (sent,) = remote.pushed[-1][0]
    assert sent["source_links"] == ["https://gitlab.com/owner/mod", "https://github.com/owner/mod"]
    assert sent["channel_links"] == ["https://discord.gg/New"]

    # The description changing alone sends the item again, with no new version.
    store.enqueue(dict(item("h2", 200), links={"source": [], "channel": []}), "update", 3000)
    assert pipeline_remote.sync(store, remote, 3001) == (0, 1)
    (sent,) = remote.pushed[-1][0]
    assert sent["source_links"] == ["https://github.com/owner/mod"]
    assert pipeline_remote.sync(store, remote, 3002) == (0, 0)


def test_items_seen_before_links_were_kept_are_read_once_and_an_unreturned_item_is_not_asked_again(env):
    cfg, store, fetcher, scanner = env
    fetcher.versions = {"h1": [DLL], "h9": [DLL]}
    store.enqueue(dict(item("h1", 100), links=None), "new", 1000)
    run_one(cfg, store, fetcher, scanner, 1001)
    store.enqueue(dict(item("h9", 100), id="43", links=None), "new", 1000)
    run_one(cfg, store, fetcher, scanner, 1002)
    assert sorted(store.without_desc_links(10, 1500)) == ["42", "43"]
    store.set_desc_links(["42", "43"], {"42": {"source": ["https://github.com/o/r"], "channel": []}}, 1500)
    assert store.without_desc_links(10, 1500) == [] and store.count_without_desc_links(1500) == 0
    # The item Steam left out is asked about again after a week; the one it returned is not.
    assert store.without_desc_links(10, 1501 + 7 * 86400) == ["43"]
    remote = FakeRemote()
    pipeline_remote.sync(store, remote, 2000)
    sent = {i["workshop_id"]: i["source_links"] for batch, _ in remote.pushed for i in batch}
    assert sent == {42: ["https://github.com/o/r"], 43: []}


def test_an_about_read_before_links_is_listed_and_read_again_by_the_next_version(env):
    cfg, store, _, scanner = env
    fetcher = AboutFetcher()
    body = b"<ModMetaData><packageId>Some.Mod</packageId><url>https://github.com/owner/mod</url></ModMetaData>"
    fetcher.versions = {"h1": [DLL, ("About/About.xml", 100, "x" * 40)], "h2": [DLL, ("About/About.xml", 100, "x" * 40)]}
    fetcher.abouts = {"h1": body, "h2": body}
    store.enqueue(item("h1", 100), "new", 1000)
    run_one(cfg, store, fetcher, scanner, 1001)
    # As an older build stored it: the same About.xml, read without links.
    row = store.newest_done("42")
    meta = json.loads(row["meta"])
    del meta["about"]["links"]
    store.db.execute("UPDATE versions SET meta=? WHERE id='42' AND hcontent='h1'", (json.dumps(meta),))
    store.db.commit()
    assert [r["hcontent"] for r in store.about_without_links(10)] == ["h1"] and store.count_about_without_links() == 1
    store.enqueue(item("h2", 200), "update", 2000)
    run_one(cfg, store, fetcher, scanner, 2001)
    assert store.about_without_links(10) == []
    remote = FakeRemote()
    pipeline_remote.sync(store, remote, 3000)
    assert remote.pushed[0][0][0]["source_links"] == ["https://github.com/owner/mod"]


def test_items_go_without_links_while_the_columns_are_missing_and_again_with_them_once_they_exist(env):
    cfg, store, fetcher, scanner = env
    fetcher.versions = {"h1": [DLL]}
    store.enqueue(dict(item("h1", 100), links={"source": ["https://github.com/o/r"], "channel": []}), "new", 1000)
    run_one(cfg, store, fetcher, scanner, 1001)

    class NoLinkColumns(FakeRemote):
        columns = False

        def push(self, items, versions):
            if not self.columns and any("source_links" in i for i in items):
                raise pipeline_remote.RemoteError(pipeline_remote.NO_LINK_COLUMNS)
            super().push(items, versions)

        def has_link_columns(self):
            return self.columns

    remote, done = NoLinkColumns(), {}
    assert pipeline_remote.sync(store, remote, 2000, done=done) == (1, 0)
    assert done["links_missing"] and store.unsynced_count() == 0 and store.unsynced_item_count() == 0
    ((items, versions),) = remote.pushed
    assert "source_links" not in items[0] and [v["hcontent"] for v in versions] == ["h1"]

    done = {}
    assert pipeline_remote.sync(store, remote, 2100, done=done) == (0, 0) and done["links_missing"]
    remote.columns = True
    done = {}
    assert pipeline_remote.sync(store, remote, 2200, done=done) == (0, 1) and "links_missing" not in done
    assert remote.pushed[-1][0][0]["source_links"] == ["https://github.com/o/r"]
    assert pipeline_remote.sync(store, remote, 2300) == (0, 0)
