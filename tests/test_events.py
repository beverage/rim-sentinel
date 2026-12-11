"""Events as the sentinel schema keeps them, the run record, and what a run does after downtime."""

import json
import re
from pathlib import Path

import pytest

from rim_sentinel import cli, config, events, pipeline, profile, remote, steam
from rim_sentinel.store import Store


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


def listed(i, h, t=100, created=1):
    return {"id": i, "hcontent": h, "title": "Some Mod", "creator": "1", "time_created": created, "time_updated": t,
            "file_size": 10, "subs": 5, "file_type": 0, "banned": False, "consumer_appid": 294100}


def finding(cls, what, tier, where="A::B", file="Assemblies/Foo.dll", context=None):
    return {"Tier": tier, "Class": cls, "What": what, "Where": where, "File": file, "Context": context}


# Summaries


def test_summaries_say_what_changed_in_plain_words():
    keys = ["process|System.Diagnostics.Process", "network|System.Net.WebClient",
            "script-host|Lua", "script-host|PowerShell"]
    assert events.summary("alert", keys, "h1") == (
        "This update can do something rim-sentinel alerts on: it can start other programs, uses the network "
        "and can run scripts inside the game (Lua, PowerShell).")
    assert events.summary("gain", ["network|X"], None) == (
        "This new mod's first version has capabilities to review: it uses the network.")
    assert events.summary("new-host", [f"url|h{n}.example" for n in range(7)], "h1") == (
        "This update names web hosts the last version did not: h0.example, h1.example, h2.example, h3.example, "
        "h4.example and 2 more.")
    assert events.summary("bundle", ["Python: a.py"], None, {"count": 4}) == (
        "The Python bundled with this version holds 4 files no official release published.")
    assert events.summary("repost", ["package|a.b|Old Mod (7)", "namespace|A|Old Mod (7)"], None) == (
        "This new mod shares a package id or a code namespace with an older mod by another author: Old Mod (7).")


def test_elevation_and_persistence_name_their_kinds():
    keys = ["persistence|scheduled task", "elevation|runas", "persistence|autostart", "elevation|SYSTEM account"]
    assert events.summary("alert", keys, None) == (
        "This version can do something rim-sentinel alerts on: it can make code run on its own outside the game "
        "(autostart, scheduled task) and can ask for or act with administrator rights (SYSTEM account, runas).")


def test_a_creator_files_event_names_the_older_mods_that_hold_its_files():
    detail = {"items": [{"id": 11, "title": "Old A", "files": 3}, {"id": 12, "title": "Old B", "files": 1}]}
    assert events.summary("creator-files", ["process|System.Diagnostics.Process"], None, detail) == (
        "This new mod's first version has capabilities whose files are byte for byte in older mods by the "
        "same creator (11, 12): it can start other programs.")


def test_every_kind_a_scan_raises_is_one_the_schema_accepts():
    sql = (Path(__file__).resolve().parents[1] / "sql" / "sentinel-schema.sql").read_text(encoding="utf-8")
    lists = [set(re.findall(r"'([a-z-]+)'", part.split("))", 1)[0]))
             for part in sql.split("check (kind in (")[1:]]
    assert len(lists) == 2 and lists[0] == lists[1]  # the new table's check and the one that replaces an old table's
    raised = {"alert", "gain", "new-host", "new-assembly", "first-code", "repost", "creator-files", "bundle",
              "bundle-unchecked"}
    assert raised == lists[0]
    for kind in raised:
        assert "raised a" not in events.summary(kind, ["process|X"], None, {"count": 1})


def test_a_class_without_words_is_still_named():
    assert events.summary("gain", ["brand-new|X"], "h1") == (
        "This update gained capabilities to review: it has findings of the class brand-new.")


def test_every_scanner_class_with_a_key_has_words():
    # The classes rim-sentinel can key on: every alert and review class in the scanner's table.
    with open("scanner/Classes.cs", encoding="utf-8") as fh:
        classes = set(fh.read().split('new("')[1:])
    named = {c.split('"', 1)[0] for c in classes}
    tiers = {c.split('"', 1)[0]: c.split('"')[2] for c in classes}
    keyed = {c for c in named if tiers[c] in ("alert", "review")} | {"url", "archive"}
    assert keyed - set(events.PHRASES) == set()


# Evidence


def test_evidence_keeps_every_alert_hit_and_three_of_each_other_key():
    proc = [finding("process", "System.Diagnostics.Process::Start", "alert", where=f"A::M{n}") for n in range(5)]
    net = [finding("network", "System.Net.WebClient::DownloadString", "review", where=f"A::N{n}") for n in range(5)]
    other = [finding("registry", "Microsoft.Win32.Registry::GetValue", "review")]
    keys = ["process|System.Diagnostics.Process", "network|System.Net.WebClient"]
    cur = profile.build(proc + net + other, [])
    got = events.evidence(proc + net + other, keys, cur["keys"])
    assert [e["location"] for e in got if e["class"] == "process"] == [f"A::M{n}" for n in range(5)]
    assert [e["location"] for e in got if e["class"] == "network"] == ["A::N0", "A::N1", "A::N2"]
    assert not [e for e in got if e["class"] == "registry"]        # not one of the event's keys


def test_evidence_cuts_long_context_and_caps_alert_hits():
    many = [finding("process", "System.Diagnostics.Process::Start", "alert", context="x" * 900)] * 300
    got = events.evidence(many, ["process|System.Diagnostics.Process"], {"process|System.Diagnostics.Process": "alert"})
    assert len(got) == events.EVIDENCE_MAX and len(got[0]["context"]) == events.CONTEXT_MAX


# Merging local events into sentinel rows


def finish(store, i, h, rules="2026-12-10d", synced=1):
    store.enqueue(listed(i, h), "new", 1)
    store.finish(i, h, "scanned", {"keys": {}, "asm": [], "rules": rules}, {}, {}, 2)
    store.db.execute("UPDATE versions SET synced=? WHERE id=? AND hcontent=?", (synced, i, h))
    store.db.commit()


def test_two_bundle_events_of_one_version_merge_into_one_row(store):
    finish(store, "42", "h1")
    store.event(10, "42", "h1", "bundle", {"keys": ["Python: a.py"], "count": 1, "previous": None,
                                           "title": "T", "subs": 9, "result": "/dev/shm/x.json"},
                rules="r1", summary="first", evidence=[])
    store.event(20, "42", "h1", "bundle", {"keys": ["Python: a.py", "Python: b.py"], "count": 2, "previous": None,
                                           "unchecked": ["numpy 2.0: no archive"]},
                rules="r1", summary="second", evidence=[])
    [g] = remote.event_rows(store.events_of("42", "h1", "bundle"))
    row = g["row"]
    assert row["keys"] == ["Python: a.py", "Python: b.py"] and row["detail"] == {
        "count": 3, "unchecked": ["numpy 2.0: no archive"]}               # no title, subscribers or local path
    assert row["raised_at"].startswith("1970-01-01T00:00:10") and row["level"] == "alert"
    assert row["summary"] == "The Python bundled with this version holds 3 files no official release published."
    assert g["ns"] == [1, 2]


def test_an_event_from_before_evidence_takes_its_versions_rules_and_its_findings_file(store, tmp_path):
    finish(store, "42", "h2", rules="2026-12-09c")
    store.db.execute("INSERT INTO events(at, id, hcontent, kind, detail) VALUES(5, '42', 'h2', 'alert', ?)",
                     (json.dumps({"keys": ["process|System.Diagnostics.Process"], "previous": "h1",
                                  "samples": {"process|System.Diagnostics.Process": ["kept sample"]}}),))
    flagged = tmp_path / "flagged"
    (flagged / "42").mkdir(parents=True)
    lines = [finding("process", "System.Diagnostics.Process::Start", "alert", where=f"A::M{n}") for n in range(4)]
    lines.append(finding("network", "System.Net.WebClient::DownloadData", "review"))   # not this event's key
    (flagged / "42" / "h2.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
    [g] = remote.event_rows(store.events_of("42", "h2", "alert"), flagged)
    assert g["row"]["rules"] == "2026-12-09c" and g["row"]["previous_hcontent"] == "h1"
    assert g["row"]["summary"] == "This update can do something rim-sentinel alerts on: it can start other programs."
    assert [e["location"] for e in g["evidence"]] == ["A::M0", "A::M1", "A::M2", "A::M3"]

    # With no findings file, the samples it kept, at the event's level.
    [g] = remote.event_rows(store.events_of("42", "h2", "alert"), tmp_path / "nowhere")
    assert g["evidence"] == [{"key": "process|System.Diagnostics.Process", "tier": "alert", "class": "process",
                              "what": "kept sample", "location": None, "context": None, "file": None}]


class Sentinel(remote.Remote):
    """The sentinel schema, answering an events upsert with ids."""

    def __init__(self):
        super().__init__("https://x.supabase.co", "k", schema="sentinel")
        self.calls, self.next_id = [], 100

    def request(self, method, path, body=None, prefer=None):
        self.calls.append((method, path, body, prefer))
        if method == "POST" and path.startswith("/rest/v1/events"):
            out = []
            for r in body:
                self.next_id += 1
                out.append({"id": self.next_id, **{k: r[k] for k in ("workshop_id", "hcontent", "kind", "rules")}})
            return json.dumps(out).encode()
        return b"[]"


def test_events_wait_for_their_version_then_go_with_evidence_and_runs_follow(store):
    finish(store, "42", "h1", synced=0)
    proof = [{"key": "k", "tier": "alert", "class": "process", "what": "w", "location": f"A::M{n}", "context": None,
              "file": "f"} for n in range(2)]
    store.event(10, "42", "h1", "alert", {"keys": ["k"], "previous": None}, rules="r", summary="s", evidence=proof)
    store.record_run({"host": "pi", "started_at": 100, "ended_at": 160, "outcome": "ok", "covered_from": 0,
                      "covered_to": 90, "rules": "r"})
    s, done = Sentinel(), {"events": 0, "runs": 0}
    remote.sync_sentinel(store, s, done)
    assert done == {"events": 0, "runs": 1}                 # its version is not in Supabase yet
    assert store.unsynced_event_count() == 1

    store.db.execute("UPDATE versions SET synced=1")
    store.db.commit()
    remote.sync_sentinel(store, s, done)
    assert done == {"events": 1, "runs": 1} and store.unsynced_event_count() == 0
    methods = [(m, p.split("?")[0]) for m, p, _, _ in s.calls]
    assert methods == [("POST", "/rest/v1/runs"), ("POST", "/rest/v1/events"), ("DELETE", "/rest/v1/evidence"),
                       ("POST", "/rest/v1/evidence")]
    run = s.calls[0][2][0]
    assert run["started_at"] == "1970-01-01T00:01:40+00:00" and run["covered_to"] == "1970-01-01T00:01:30+00:00"
    assert "on_conflict=workshop_id,hcontent,kind,rules" in s.calls[1][1]
    assert s.calls[2][1].endswith("event_id=in.(101)")
    assert [(e["event_id"], e["n"]) for e in s.calls[3][2]] == [(101, 0), (101, 1)]


def test_a_later_event_of_a_sent_version_and_kind_resends_the_merged_row(store):
    finish(store, "42", "h1")
    store.event(10, "42", "h1", "bundle", {"keys": ["a"], "count": 1}, rules="r", summary="s", evidence=[])
    s, done = Sentinel(), {"events": 0, "runs": 0}
    remote.sync_sentinel(store, s, done)
    store.event(20, "42", "h1", "bundle", {"keys": ["b"], "count": 1}, rules="r", summary="s", evidence=[])
    remote.sync_sentinel(store, s, done)
    last = [c for c in s.calls if c[1].startswith("/rest/v1/events")][-1][2]
    assert len(last) == 1 and last[0]["keys"] == ["a", "b"] and last[0]["detail"]["count"] == 2


# Downtime: how far a poll reads back, and what it reports


def pages(times):
    """A listing that never ends: every page holds `times`, with a fresh cursor."""
    n = iter(range(10**6))
    return lambda url: {"response": {"publishedfiledetails": [
        {"publishedfileid": str(t), "time_updated": t, "time_created": t, "hcontent_file": str(t), "file_type": 0,
         "consumer_appid": 294100, "title": "x"} for t in times], "next_cursor": f"c{next(n)}"}}


def test_a_poll_that_runs_out_of_pages_says_how_far_back_it_read():
    info = {}
    steam.recent("k", since=0, margin=0, max_pages=2, get=pages([900, 800]), info=info)
    assert info["reached"] == 800
    info = {}
    steam.recent("k", since=850, margin=0, max_pages=2, get=pages([900, 800]), info=info)
    assert info["reached"] == 850                       # an old entry on the first page: the floor was reached


def test_a_poll_resumes_from_local_state_then_supabase_then_two_hours_back(cfg, store):
    class Runs:
        def __init__(self, last):
            self.last = last

        def last_covered(self):
            return self.last

    now = 100 * 86400
    assert cli.resume_point(cfg, store, Runs(now - 5000), now, 2) == (now - 5000, "supabase")
    assert cli.resume_point(cfg, store, Runs(None), now, 2) == (now - 7200, "default")
    assert cli.resume_point(cfg, store, None, now, 2) == (now - 7200, "default")
    assert cli.resume_point(cfg, store, Runs(1), now, 2) == (now - cli.MAX_RESUME_S, "supabase")
    store.put("checkpoint", now - 60)
    assert cli.resume_point(cfg, store, Runs(now - 5000), now, 2) == (now - 60, "local")


def test_reconcile_queues_what_supabase_lacks_once_a_day(cfg, store, monkeypatch):
    class Mods:
        def latest_versions(self):
            return {"1": "a", "2": "b", "3": "c"}

    current = {"1": listed("1", "a"), "2": listed("2", "b2")}          # 3 is gone from Steam
    monkeypatch.setattr(steam, "details", lambda key, ids: current)
    assert cli.reconcile(cfg, store, Mods(), 1000) == 1
    assert [r["hcontent"] for r in store.queued()] == ["b2"]
    assert store.queued()[0]["why"] == "reconcile"
    assert cli.reconcile(cfg, store, Mods(), 2000) is None             # not due for a day
    assert cli.reconcile(cfg, store, Mods(), 2000, force=True) == 0    # already queued
    assert cli.reconcile(cfg, store, None, 10**6) is None              # no Supabase, nothing to compare with


# The run record


def records(store):
    return [json.loads(r["record"]) for r in store.db.execute("SELECT record FROM runs ORDER BY n")]


def test_a_run_whose_self_test_fails_is_recorded_as_failed(cfg, store, monkeypatch):
    monkeypatch.setattr(cli, "selftest", lambda cfg: (False, "self-test FAILED: canary"))
    assert cli.run(cfg, store, 1) == 3
    [rec] = records(store)
    assert rec["outcome"] == "failed" and rec["selftest"] is False and rec["note"] == "self-test FAILED: canary"
    assert "covered_from" not in rec and rec["ended_at"] >= rec["started_at"]


def test_a_run_records_the_stretch_it_read_and_how_it_ended(cfg, store, monkeypatch):
    monkeypatch.setattr(cli, "selftest", lambda cfg: (True, "self-test passed"))
    monkeypatch.setattr(cli, "connect", lambda cfg: None)
    monkeypatch.setattr(steam, "recent", lambda key, since, margin, info=None: (
        info.update(reached=since - margin) or ([listed("7", "h9", t=since + 5)], 2)))
    monkeypatch.setattr(cli, "fetcher_for", lambda cfg: object())
    monkeypatch.setattr(cli, "scan", lambda *a, **k: (1, True))
    monkeypatch.setattr(cli, "about", lambda *a, **k: 0)
    store.put("checkpoint", 10_000)
    assert cli.run(cfg, store, 1) == 0
    [rec] = records(store)
    assert rec["outcome"] == "ok" and rec["resumed_from"] == "local" and rec["queued"] == 1
    assert (rec["covered_from"], rec["covered_to"]) == (10_000 - 3600, 10_005)
    assert rec["scanned"] == 1 and rec["queue_left"] == 1 and rec["rules"] == profile.RULES

    # A missing tool after the poll: the run is partial, and the record says why.
    def missing(cfg):
        raise SystemExit("missing: build/depotdownloader")

    monkeypatch.setattr(cli, "fetcher_for", missing)
    with pytest.raises(SystemExit):
        cli.run(cfg, store, 1)
    rec = records(store)[-1]
    assert rec["outcome"] == "partial" and rec["note"] == "SystemExit: missing: build/depotdownloader"


def test_an_alert_file_lists_every_hit_behind_its_keys(cfg):
    proof = [{"key": "process|P", "tier": "alert", "class": "process", "what": "P::Start", "location": f"A::M{n}",
              "context": None, "file": "f.dll"} for n in range(5)]
    detail = {"title": "T", "subs": 1, "time_updated": 1, "previous": None, "keys": ["process|P"],
              "samples": {"process|P": ["only one sample"]}}
    text = pipeline.raise_alert(cfg, "42", "h1", detail, 1, evidence=proof).read_text()
    assert text.count("P::Start @ A::M") == 5 and "only one sample" not in text and "flagged" not in text
