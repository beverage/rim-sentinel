# Operations

Running rim-sentinel past the first install: how far back it reads and what it misses while
stopped, how Steam's login limit paces it, scheduling it by hand or on another machine, what its
data folder holds and every setting. The [README](../README.md#setting-it-up) covers installing
it.

## The first poll

The first poll reads the last 3 hours of uploads: it starts 2 hours back, and every poll also
reads the hour before where it starts, which overlaps the poll before it. With Supabase set up,
a poll that finds no checkpoint in local state (as after a reboot clears a folder in memory)
resumes from Supabase instead, as [Downtime](#downtime) describes.

## Downtime

A run that finds no local checkpoint resumes from the end of the newest stretch in
`sentinel.runs`, at most 30 days back. The first run after that, and one run a day, also compares
each item's current version on Steam with the newest version `mods.items` holds and queues any
that differ, which covers a queue the reboot lost. What no backfill can recover: Steam lists only
an item's current version, so a version uploaded and replaced while nothing was watching is never
seen. A capability gained across the gap still shows, against the version before it. A poll that
runs out of pages before reaching its checkpoint says so and records how far back it read, so the
rest stays visible as a gap.

## Steam logins

Steam limits logins per address. A version costs one or two anonymous logins, spaced
`LOGIN_GAP_S` apart; a refused login ends the run, and the queue waits for the next one.

## Running on a schedule

`deploy/setup.sh` schedules runs. This is what it sets up, for doing it by hand or changing it.

**Linux with systemd.** The units in `deploy/` expect the code at `~/rim-sentinel`, `dotnet` at
`~/.dotnet/dotnet` and Python 3.11 or later at `/usr/bin/python3`. The setup writes them with
the clone's own folder and the Python and dotnet it found. By hand, clone into `~/rim-sentinel`,
and if your `dotnet` is elsewhere (`which dotnet`), change `DOTNET` and `DOTNET_ROOT` in
`deploy/rim-sentinel.service` to match. Then:

```bash
mkdir -p ~/.config/systemd/user
cp deploy/rim-sentinel.service deploy/rim-sentinel.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now rim-sentinel.timer
loginctl enable-linger "$USER"    # keep the timer running while you are logged out
```

The timer starts a run 5 minutes after the last one ends, so runs never overlap, and a run gets
25 minutes. Under WSL the timer fires only while WSL is running. To keep runs out of the way of
another heavy job on the same machine, set `YIELD_TO` in the env file to its systemd user units,
separated by spaces: a run due while one of them runs is skipped. Only the timer reads it: runs
scheduled with cron, as on macOS, ignore it.

To install on another machine over SSH instead, `deploy/deploy.sh` copies the code and tools to
`~/rim-sentinel` there and installs the same units. It first runs the self-test on the machine
you run it on, which therefore needs the .NET runtime and Python 3.11 or later too. It refuses
when the self-test fails, and while a run is going, since a run uses the files it replaces.

```bash
deploy/deploy.sh --host HOST --key-file path/to/steam-api-key   # copy to ~/rim-sentinel, install the units
deploy/deploy.sh --host HOST --set RIM_SENTINEL_DATA=/srv/rim-sentinel --enable   # a setting, then start the timer
```

`--set KEY=VALUE` writes one setting into that machine's env file, replacing its line. Arguments
you give every time can go in `deploy/deploy.local`, one or more per line, ahead of the ones you
type; a line starting `--set ` is one setting, spaces and all. git ignores that file.

**macOS, or Linux without systemd.** The setup adds this line to your crontab, ending in
`# rim-sentinel` so that a second setup replaces it rather than adding another:

```
*/30 * * * * cd '/path/to/rim-sentinel' && PYTHONPATH=src '/path/to/python3' -m rim_sentinel run >> '/path/to/data/cron.log' 2>&1 # rim-sentinel
```

cron runs commands with a short `PATH`, so the line gives `python3` by its full path and the env
file holds a `DOTNET=` line with the path of `dotnet`. A run started while another still holds
the lock prints `another rim-sentinel command holds the lock; nothing done` and exits.

`deploy/setup.sh` holds the run lock while it builds, so it stops if a run is going and a run
that comes due waits for the next turn.

## The data folder

All data lives in one folder: `RIM_SENTINEL_DATA`, else `~/.local/share/rim-sentinel`. It holds
`state.sqlite`, `run.log`, `reports/`, `alerts/`, `bundles/` and `upstream/` (bundle checks and
the upstream file hashes they read), `siblings/` (manifests of creators' older items) and a work
folder per version, deleted after each scan. Each event in `state.sqlite` keeps its own evidence
(see [The sentinel schema](supabase.md#the-sentinel-schema)); a `flagged/` folder from an older
rim-sentinel is read once, when the events it belongs to are sent, and can be deleted after. A
folder in memory, such as one under `/dev/shm` on Linux, spares an SD card, but a reboot clears
it: with Supabase set up, each item is then compared with its last version there and the watch
resumes from the last run recorded there, and without Supabase every item starts over as first
seen.

## Settings

Settings come from the environment, then `~/.config/rim-sentinel/env` (or the file
`RIM_SENTINEL_ENV` names):

| Name | Default | Meaning |
|---|---|---|
| `STEAM_API_KEY` or `STEAM_API_KEY_FILE` | none | Steam Web API key, for QueryFiles |
| `ALERT_CMD` | none | run with each alert file's path as its last argument |
| `SUPABASE_URL`, `SUPABASE_SECRET_KEY` | none | the project holding the `mods` and `sentinel` schemas |
| `SUPABASE_ENV` | none | another KEY=VALUE file to read those two from |
| `LOGIN_GAP_S` | 10 | seconds between DepotDownloader logins |
| `CAP_MB` | 400 | most code bytes fetched per version, zips and what is taken out of them included |
| `ARCHIVE_MB` | 64 | largest zip fetched and opened; 0 skips zips as before |
| `SIBLING_MAX` | 3 | most manifests of a creator's other items read to explain a new item's keys; 0 reads only local state |
| `BUNDLE_MIN` | 15 | most minutes one bundle check spends fetching from upstream; 0 turns the check off in runs |
| `YIELD_TO` | none | systemd user units, separated by spaces; a timer run due while one of them runs is skipped (cron runs ignore it) |
| `DOTNET`, `DEPOTDOWNLOADER`, `MODSCAN`, `KNOWN`, `CANARY` | see `config.py` | tool paths |
