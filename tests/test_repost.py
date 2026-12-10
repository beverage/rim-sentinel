"""A newly published mod that carries another author's package ID or namespaces."""

import json
import urllib.parse

import pytest

from rim_sentinel import remote, repost
from rim_sentinel.remote import RemoteError

DAY = 86400


def item(i, creator, created, pids=(), ns=(), title=None):
    return {"id": str(i), "title": title or f"Mod {i}", "creator": creator, "created": created,
            "package_ids": set(pids), "ns": set(ns)}


ME = {"id": "9", "creator": "thief", "created": 100 * DAY, "package_id": "orig.mod", "ns": ["OrigMod", "OrigMod.Patches"]}


def test_library_and_game_namespaces_are_not_a_mods_own():
    assert repost.own_namespaces(["HarmonyLib", "System.Runtime.CompilerServices", "Microsoft.CodeAnalysis",
                                  "Verse", "RimWorld.Planet", "MonoMod.Utils", "Multiplayer.API", "iced.Intel",
                                  "OrigMod", "OrigMod.Patches", "Multiplayer.Client"]) == \
        ["Multiplayer.Client", "OrigMod", "OrigMod.Patches"]


def test_an_older_item_by_another_creator_matches_on_package_id_and_namespaces():
    orig = item(1, "author", 10 * DAY, pids=["orig.mod"], ns=["OrigMod", "HarmonyLib"], title="Orig Mod")
    assert repost.matches(ME, [orig]) == ["namespace|OrigMod|Orig Mod (1)", "package|orig.mod|Orig Mod (1)"]


def test_the_same_creator_a_newer_item_an_unknown_creator_and_itself_do_not_match():
    same = item(1, "thief", 10 * DAY, pids=["orig.mod"], ns=["OrigMod"])
    newer = item(2, "author", 101 * DAY, pids=["orig.mod"], ns=["OrigMod"])
    unknown = item(3, None, 10 * DAY, pids=["orig.mod"], ns=["OrigMod"])
    me_again = item(9, "author", 10 * DAY, pids=["orig.mod"], ns=["OrigMod"])
    assert repost.matches(ME, [same, newer, unknown, me_again]) == []
    assert repost.matches({**ME, "creator": None}, [item(1, "author", 10 * DAY, pids=["orig.mod"])]) == []


def test_an_unknown_publication_date_still_matches():
    o = item(1, "author", None, ns=["OrigMod"])
    assert repost.matches(ME, [o]) == ["namespace|OrigMod|Mod 1 (1)"]


def test_a_namespace_three_creators_ship_is_a_library_and_does_not_match():
    shared = [item(i, f"c{i}", 10 * DAY, ns=["SettingsHelper", "OrigMod" if i == 1 else f"Other{i}"]) for i in range(1, 4)]
    me = {**ME, "ns": ["SettingsHelper", "OrigMod"], "package_id": None}
    assert repost.matches(me, shared) == ["namespace|OrigMod|Mod 1 (1)"]
    # Two creators are not enough to call it a library.
    assert repost.matches(me, shared[:2]) == ["namespace|OrigMod|Mod 1 (1)", "namespace|SettingsHelper|Mod 1 (1)",
                                              "namespace|SettingsHelper|Mod 2 (2)"]


def test_merge_folds_versions_into_items():
    rows = [{"id": 1, "title": "A", "creator": "x", "created": 5, "package_id": "a.a", "ns": ["A"]},
            {"id": "1", "title": "A", "creator": "x", "created": 5, "package_id": "a.b", "ns": ["B"]},
            {"id": 2, "title": "B", "creator": "y", "created": 6, "package_id": None, "ns": []}]
    m = {o["id"]: o for o in repost.merge(rows)}
    assert m["1"]["package_ids"] == {"a.a", "a.b"} and m["1"]["ns"] == {"A", "B"} and m["2"]["package_ids"] == set()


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


def test_remote_sharing_asks_for_package_ids_and_namespaces_and_leaves_out_what_a_filter_cannot_hold():
    answer = [{"workshop_id": 1, "package_id": "orig.mod", "namespaces": ["OrigMod"],
               "items": {"title": "Orig", "creator": "author", "created_at": "1970-01-11T00:00:00+00:00"}}]
    r = Recorder([json.dumps(answer).encode()])
    rows = r.sharing(["orig.mod", None, "bad,id"], ["OrigMod", "Odd)Name"])
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(r.calls[0][1]).query)
    assert q["or"] == ["(package_id.in.(orig.mod),namespaces.ov.{OrigMod})"]
    assert rows == [{"id": "1", "title": "Orig", "creator": "author", "created": 10 * DAY, "package_id": "orig.mod",
                     "ns": ["OrigMod"]}]
    assert Recorder().sharing([None], ["Odd)Name"]) == []


def test_remote_sharing_without_the_column_says_how_to_add_it():
    r = Recorder([RemoteError('Supabase HTTP 400: {"code":"42703","message":"column versions.namespaces does not exist"}')])
    with pytest.raises(RemoteError, match="namespaces column is missing"):
        r.sharing(["orig.mod"], ["OrigMod"])


def test_a_version_is_sent_with_its_namespaces():
    v = {"id": "1", "hcontent": "h", "time_updated": 100, "meta": json.dumps({"about": {}}), "file_size": 0,
         "profile": json.dumps({"keys": {}, "asm": ["a.dll"], "ns": ["OrigMod"], "rules": "x"}), "status": "scanned",
         "done": 100}
    assert remote.version_payload(v)["namespaces"] == ["OrigMod"]
