"""Version size: sent with every version, and filled in for versions sent before it was."""

import json

import pytest

from rim_sentinel import remote
from rim_sentinel.store import Store


def queued(i, h, size):
    return {"id": i, "hcontent": h, "title": "T", "creator": "1", "time_created": 1, "time_updated": 100,
            "file_size": size, "subs": 0}


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.sqlite")
    yield s
    s.close()


class Recorder(remote.Remote):
    """A Remote whose requests are recorded and answered from a list."""

    def __init__(self, answers=()):
        super().__init__("https://x.supabase.co", "k")
        self.calls, self.answers = [], list(answers)

    def request(self, method, path, body=None, prefer=None):
        self.calls.append((method, path, body, prefer))
        a = self.answers.pop(0) if self.answers else b"[]"
        if isinstance(a, Exception):
            raise a
        return a


def test_a_version_carries_its_size_and_an_unknown_size_goes_as_null(store):
    store.enqueue(queued("42", "h1", 620_345_123), "new", 1)
    store.enqueue(queued("43", "h2", 0), "new", 1)
    for i, h in (("42", "h1"), ("43", "h2")):
        store.finish(i, h, "scanned", {"keys": {}, "asm": []}, {}, {"files": 3}, 2)
    sizes = {v["workshop_id"]: v["file_size"] for v in map(remote.version_payload, store.unsynced(10))}
    assert sizes == {42: 620_345_123, 43: None}


def test_backfill_takes_local_state_first_then_steam_for_current_versions_only(store):
    store.enqueue(queued("1", "a", 500), "new", 1)
    page = json.dumps([{"workshop_id": 1, "hcontent": "a"}, {"workshop_id": 2, "hcontent": "b"},
                       {"workshop_id": 3, "hcontent": "old"}, {"workshop_id": 4, "hcontent": "d"}]).encode()
    r = Recorder([page])
    asked = []

    def details(ids):
        asked.append(sorted(ids))
        return {"2": {"hcontent": "b", "file_size": 700}, "3": {"hcontent": "new", "file_size": 900}}

    found, source, left = remote.backfill_sizes(store, r, details)
    assert found == {("1", "a"): 500, ("2", "b"): 700}
    assert source == {"local": 1, "steam": 1}
    assert left == [("3", "old"), ("4", "d")]          # 3 has moved on; Steam does not know 4
    assert asked == [["2", "3", "4"]]                    # Steam is asked only for what state lacks
    method, path, body, prefer = r.calls[-1]
    assert (method, prefer) == ("POST", remote.UPSERT) and "on_conflict=workshop_id,hcontent" in path
    assert body == [{"workshop_id": 1, "hcontent": "a", "file_size": 500},
                    {"workshop_id": 2, "hcontent": "b", "file_size": 700}]   # no other column touched


def test_a_dry_run_writes_nothing_and_no_key_means_local_state_only(store):
    store.enqueue(queued("1", "a", 500), "new", 1)
    r = Recorder([json.dumps([{"workshop_id": 1, "hcontent": "a"}, {"workshop_id": 2, "hcontent": "b"}]).encode()])
    found, source, left = remote.backfill_sizes(store, r, None, write=False)
    assert found == {("1", "a"): 500} and left == [("2", "b")]
    assert [c[0] for c in r.calls] == ["GET"]


def test_sizeless_reads_every_page():
    pages = [json.dumps([{"workshop_id": n, "hcontent": "h"} for n in range(2)]).encode(),
             json.dumps([{"workshop_id": 9, "hcontent": "h"}]).encode()]
    r = Recorder(pages)
    assert r.sizeless(page=2) == [("0", "h"), ("1", "h"), ("9", "h")]
    assert "file_size=is.null" in r.calls[0][1] and "offset=2" in r.calls[1][1]


def test_a_schema_without_the_column_says_how_to_add_it():
    missing = remote.RemoteError('Supabase HTTP 400: {"code":"PGRST204","message":"Could not find the '
                                 "'file_size' column of 'versions' in the schema cache\"}")
    r = Recorder([b"", missing])
    with pytest.raises(remote.RemoteError, match="file_size column is missing"):
        r.push([{"workshop_id": 1}], [{"workshop_id": 1, "hcontent": "a", "file_size": 5}])
    other = remote.RemoteError("Supabase HTTP 500: boom")
    with pytest.raises(remote.RemoteError, match="boom"):
        Recorder([b"", other]).push([{"workshop_id": 1}], [{"workshop_id": 1}])


def test_reading_sizes_without_the_column_says_how_to_add_it():
    missing = remote.RemoteError('Supabase HTTP 400: {"code":"42703","message":"column versions.file_size does not exist"}')
    with pytest.raises(remote.RemoteError, match="file_size column is missing"):
        Recorder([missing]).sizeless()
