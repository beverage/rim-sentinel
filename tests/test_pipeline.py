"""The pipeline end to end with DepotDownloader and the scanner faked."""

import json

import pytest

from rim_sentinel import config, pipeline, report
from rim_sentinel import remote as pipeline_remote
from rim_sentinel.fetch import DepotDownloader, FetchError, LoginRefused
from rim_sentinel.store import Store


def listing(files):
    rows = "\n".join(f"{size:>14} 1 {sha:<40} 0 {path}" for path, size, sha in files)
    return "Content Manifest\n\n          Size Chunks File SHA Flags Name\n" + rows + "\n"


class FakeFetcher:
    def __init__(self):
        self.versions, self.downloads, self.fail_manifest = {}, [], set()

    def manifest(self, h, work):
        if h in self.fail_manifest:
            raise FetchError("access denied")
        return listing(self.versions[h])

    def download(self, h, paths, dest, work):
        self.downloads.append((h, sorted(paths)))
        for p in paths:
            (dest / p).parent.mkdir(parents=True, exist_ok=True)
            (dest / p).write_bytes(b"MZ")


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
                        alert_cmd=None, cap_bytes=10**9)
    store = Store(cfg.db)
    yield cfg, store, FakeFetcher(), FakeScanner()
    store.close()


def item(h, t, subs=50):
    return {"id": "42", "hcontent": h, "title": "Some Mod", "creator": "1", "time_created": 1, "time_updated": t,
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
    flagged = (cfg.data / "flagged" / "42" / "h3.jsonl").read_text().splitlines()
    assert {json.loads(x)["Class"] for x in flagged} == {"network", "secrets"}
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
    digest = pipeline.code_digest({DLL[0]: DLL[2]})
    remote = FakeRemote([{"hcontent": "h1", "code_digest": digest, "capabilities": {"network|X": "review"},
                          "assemblies": ["foo.dll"], "about_parse": "ok", "package_id": "some.mod",
                          "about_sha1": "x" * 40}])
    store.enqueue(item("h2", 200), "update", 2000)
    row = store.queued(1, now=2001)[0]
    msg = pipeline.process(cfg, store, fetcher, scanner, row, now=2001, remote=remote)
    assert "code unchanged since h1 from Supabase" in msg and "[some.mod]" in msg
    assert fetcher.downloads == []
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
    assert pipeline_remote.sync(store, remote, 3000) == 2
    items, versions = remote.pushed[0]
    assert items == [{"workshop_id": 42, "title": "Some Mod", "creator": "1", "created_at": "1970-01-01T00:00:01+00:00",
                      "updated_at": "1970-01-01T00:03:20+00:00", "latest_hcontent": "h2",
                      "checked_at": "1970-01-01T00:50:00+00:00"}]
    assert [v["hcontent"] for v in versions] == ["h1", "h2"]
    assert all(v["package_id"] == "some.mod" for v in versions)
    assert not any("subs" in k for v in versions for k in v)
    assert pipeline_remote.sync(store, remote, 3001) == 0 and len(remote.pushed) == 1


def test_old_state_gains_the_new_columns_and_about_is_filled_later(env, tmp_path):
    import sqlite3

    from rim_sentinel import store as store_mod
    old = tmp_path / "old.sqlite"
    db = sqlite3.connect(old)
    db.executescript(store_mod.SCHEMA.replace(", created INTEGER", "").replace(" synced INTEGER DEFAULT 0,", ""))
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
