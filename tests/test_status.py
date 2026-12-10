"""rim-sentinel status, with and without Supabase settings."""

import dataclasses
import re

import pytest

from rim_sentinel import cli, config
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


def test_without_supabase_status_says_nothing_is_sent(cfg, store):
    out = "\n".join(cli.status_lines(cfg, store, True))
    assert "not yet in Supabase" not in out
    assert "Supabase: not set up (SUPABASE_URL, SUPABASE_SECRET_KEY); nothing is sent to it" in out
    assert "checkpoint: none (the first poll reads the last 3 hours)" in out
    assert "About.xml still to read: 0" in out and "lock: free" in out


def test_with_supabase_status_counts_what_waits_to_be_sent(cfg, store):
    cfg = dataclasses.replace(cfg, supabase_url="https://example.invalid", supabase_key="s")
    out = "\n".join(cli.status_lines(cfg, store, False))
    assert "not yet in Supabase: 0 versions, 0 items, 0 events, 0 run records" in out
    assert "not set up" not in out
    assert "starts where the newest run recorded in Supabase ends, at most 30 days back" in out
    assert "lock: held by a running command" in out
    n = store.record_run({"outcome": "ok"})
    assert "0 events, 1 run records" in "\n".join(cli.status_lines(cfg, store, True))
    store.mark_runs_synced([n])
    assert "0 events, 0 run records" in "\n".join(cli.status_lines(cfg, store, True))


def test_status_names_the_window_a_first_poll_reads(cfg, store, monkeypatch):
    said = re.search(r"reads the last (\S+) hours", "\n".join(cli.status_lines(cfg, store, True)))
    read = {}

    def recent(key, since, margin, info=None):
        read["floor"] = since - margin
        info["reached"] = since - margin
        return [], 2

    monkeypatch.setattr(cli.steam, "recent", recent)
    now = 1_000_000
    cli.poll(cfg, store, now=now)
    assert float(said.group(1)) == (now - read["floor"]) / 3600 == 3
