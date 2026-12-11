"""Creators' Steam names: read from GetPlayerSummaries, kept with the names before, sent to mods.creators."""

import json
import urllib.parse

import pytest

from rim_sentinel import cli, config, console, remote, steam
from rim_sentinel.store import Store


def item(i, creator):
    return {"id": i, "hcontent": f"h{i}", "title": f"Mod {i}", "creator": creator, "time_created": 1,
            "time_updated": 100, "file_size": 10, "subs": 0}


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.sqlite")
    yield s
    s.close()


@pytest.fixture
def cfg(tmp_path):
    return config.Config(data=tmp_path, api_key="k", dotnet="dotnet", depotdownloader=tmp_path / "dd",
                         modscan=tmp_path / "ms", known=tmp_path / "known", canary=tmp_path / "c",
                         alert_cmd=None, cap_bytes=10**9)


class Recorder(remote.Remote):
    def __init__(self, answers=()):
        super().__init__("https://x.supabase.co", "k")
        self.calls, self.answers = [], list(answers)

    def request(self, method, path, body=None, prefer=None):
        self.calls.append((method, path, body, prefer))
        a = self.answers.pop(0) if self.answers else b"[]"
        if isinstance(a, Exception):
            raise a
        return a


def test_players_asks_in_chunks_and_skips_ids_that_are_not_numbers():
    asked = []

    def get(url):
        ids = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["steamids"][0].split(",")
        asked.append(ids)
        return {"response": {"players": [{"steamid": i, "personaname": f"name{i}", "profileurl": f"u/{i}"}
                                         for i in ids if i != "3"]}}

    got = steam.players("k", ["1", "2", "3", 2, "x"], get=get, chunk=2)
    assert asked == [["1", "2"], ["3"]]
    assert got == {"1": {"name": "name1", "profile_url": "u/1"}, "2": {"name": "name2", "profile_url": "u/2"}}


def test_creators_never_read_come_first_then_the_stalest(store):
    for i, c in (("1", "100"), ("2", "200"), ("3", "300"), ("4", "100"), ("5", "")):
        store.enqueue(item(i, c), "new", 1)
    store.set_creators(["200"], {"200": {"name": "b", "profile_url": None}}, 1000)
    store.set_creators(["300"], {"300": {"name": "c", "profile_url": None}}, 5000)
    assert store.creators_due(10_000, 100, 10) == ["100", "200", "300"]
    assert store.creators_due(10_000, 6000, 10) == ["100", "200"]
    assert store.creators_due(10_000, 6000, 1) == ["100"]


def test_a_rename_keeps_the_old_name_and_an_account_steam_leaves_out_keeps_what_was_known(store):
    store.set_creators(["9"], {"9": {"name": "Old", "profile_url": "u"}}, 1)
    store.mark_creators_synced(["9"])
    store.set_creators(["9"], {"9": {"name": "New", "profile_url": "u"}}, 2)
    store.set_creators(["9"], {"9": {"name": "Old", "profile_url": "u"}}, 3)
    store.set_creators(["9"], {}, 4)
    r = store.unsynced_creators(10)[0]
    assert (r["name"], r["checked"], json.loads(r["previous"])) == ("Old", 4, ["Old", "New"])
    assert store.creators_of(["9", "8"]) == {"9": {"name": "Old", "previous": ["Old", "New"]}}


def test_sync_sends_names_after_everything_else_and_marks_them_sent(store):
    store.set_creators(["9", "8"], {"9": {"name": "Nine", "profile_url": "u/9"}}, 1_765_000_000)
    rec = Recorder()
    done = {}
    remote.sync(store, rec, 1_765_000_100, done=done)
    (method, path, body, _), = rec.calls
    assert method == "POST" and path == "/rest/v1/creators?on_conflict=steamid"
    assert body == [
        {"steamid": "8", "name": None, "profile_url": None, "previous_names": [], "checked_at": remote.iso(1_765_000_000)},
        {"steamid": "9", "name": "Nine", "profile_url": "u/9", "previous_names": [], "checked_at": remote.iso(1_765_000_000)},
    ]
    assert done["creators"] == 2 and store.unsynced_creator_count() == 0


def test_a_missing_creators_table_says_how_to_make_it_and_keeps_the_names(store):
    store.set_creators(["9"], {"9": {"name": "Nine", "profile_url": None}}, 1)
    rec = Recorder([remote.RemoteError('Supabase HTTP 404: {"code":"PGRST205","message":"... mods.creators ..."}')])
    with pytest.raises(remote.RemoteError, match="creators table is missing"):
        remote.sync(store, rec, 2)
    assert store.unsynced_creator_count() == 1


def test_names_reads_the_due_creators_and_records_what_steam_returned(cfg, store, monkeypatch):
    store.enqueue(item("1", "100"), "new", 1)
    store.enqueue(item("2", "200"), "new", 1)
    asked = []

    def players(key, ids):
        asked.append(list(ids))
        return {"100": {"name": "Hundred", "profile_url": None}}

    monkeypatch.setattr(steam, "players", players)
    assert cli.names(cfg, store, 10_000) == 2
    assert asked == [["100", "200"]]
    assert store.creators_of(["100", "200"]) == {"100": {"name": "Hundred", "previous": []}}
    assert cli.names(cfg, store, 10_001) == 0  # both were read just now, the missing one too


def test_the_console_shows_the_steam_name_beside_the_author(store, tmp_path):
    store.enqueue(item("1", "100"), "new", 1)
    store.set_creators(["100"], {"100": {"name": "Hundred", "profile_url": None}}, 1)
    client = console.LocalClient(tmp_path / "state.sqlite")
    accounts = client.creators_of({"100", "200"})
    assert accounts == {"100": {"name": "Hundred", "previous": []}}
    row = {"workshop_id": 1, "hcontent": "h1", "uploaded_at": "2026-12-09T10:00:00+00:00",
           "scanned_at": "2026-12-09T10:00:00+00:00", "capabilities": {}, "assemblies": [], "scan": "scanned",
           "author": "someone", "items": {"title": "Mod 1", "creator": "100"}}
    e = console.build_entry(row, None, creators=accounts)
    assert (e["creator"], e["creator_name"], e["creator_previous"]) == ("100", "Hundred", [])
    assert "hundred" in console.haystack(e)
