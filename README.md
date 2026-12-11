# rim-sentinel

Watches RimWorld's Steam Workshop for mod updates whose code gains a dangerous capability.

RimWorld mods ship .NET assemblies that run with the game's full permissions, and Steam installs
every update for every subscriber within hours. When an author's account is taken over, the
payload arrives as an ordinary update: that is how Downfall, a Slay the Spire mod, delivered an
info-stealer through the Workshop in December 2023, and how fractureiser spread through
CurseForge earlier that year. rim-sentinel reads each new version's code without running it,
compares it with the same item's last version, and reports what the update added.

It runs unattended on a Raspberry Pi, polling the Workshop every few minutes.

## What a version goes through

1. **Poll.** Every few minutes, the Workshop listing by last update and by publication date.
   A new depot manifest id is a new version.
2. **List.** [DepotDownloader](https://github.com/SteamRE/DepotDownloader) reads the version's
   file list (path, size, SHA-1) with an anonymous Steam login.
3. **Read About.xml** when it changed: packageId, name, author, game versions, dependencies,
   and the source and channel links its description and `<url>` give (the Steam description's
   links come with the poll).
4. **Fetch the code only.** Art, sound, text and source files are skipped, and code that
   matches the last version's by SHA-1 is not fetched again.
5. **Open archives.** Zips and PyInstaller apps are unpacked beside themselves, so their
   contents are scanned as the mod's own files. Nothing is run.
6. **Scan.** `scanner/` reads every assembly's references, P/Invoke imports, strings and method
   bodies with System.Reflection.Metadata, without loading it. Scripts and Python code are read
   as text.
7. **Compare.** Findings become coarse keys such as `network|System.Net.Http.HttpClient`, so an
   ordinary update reads as no change, and the keys are compared with the last version's.
8. **Report.** Alerts are written to `alerts/` and handed to `ALERT_CMD` when one is set. Each
   run rewrites the day's digest in `reports/`.
9. **Store.** When Supabase is set up, each version goes to the `mods` schema and each event to
   the `sentinel` schema (below).

A version raises:

| Event | When |
|---|---|
| **alert** | it gains an alert-tier key, or holds one when first seen |
| **gain** | it gains a review-tier key: network, sending data, native code, loading assemblies from bytes, registry and the rest of the 34 alert and review classes |
| **first-code** | the last version shipped no .dll or .exe and this one does |
| **new-host**, **new-assembly** | it names a URL host, or ships an assembly name, the last version did not |
| **repost** | a new item shares a packageId or namespace with an older item by another Steam account |
| **creator-files** | a new item would report a key whose files all match, by SHA-1, files in an older item by the same account |
| **bundle** | a bundled Python differs from what upstream published (see [Checking a bundled Python](#checking-a-bundled-python)) |

The alert tier is process calls other than opening a fixed web address, bundled interpreters,
script hosts run inside the game, elevation (administrator or SYSTEM rights, changed
permissions), persistence (scheduled tasks, autostarts, services, startup hooks), webhook URLs,
browser and Discord token paths, Windows DPAPI,
cryptocurrency mining strings, executables named as images or text, and assemblies whose
metadata the scanner cannot read to the end. An item seen for the first time is a baseline and
raises only alerts, unless Steam published it at most 7 days before the upload; then its
review-tier keys raise a gain too.

Every run starts by scanning a canary mod that trips all 34 alert and review classes, with nine malformed
assemblies built to stop the scan or hide what it finds. If the scan misses anything, the run
stops with an alert. [scanner/canary/README.md](scanner/canary/README.md) lists what the canary
holds, and [docs/pipeline.md](docs/pipeline.md) has every step above in full.

## Why updates are compared, not judged alone

rim-sentinel judges an update against the item's last version, not on its own. Before the first
poll it scanned 438 installed mods, and 97 had a review or alert finding, every one for an
ordinary reason: an older Harmony build, a build script, a usage counter, multiplayer networking.
A mod that has always talked to GitHub is not news. A texture pack whose update starts calling
`HttpClient` is.

Process calls are the exception. Each one is an alert on first sight, because any other check can
be routed around through a program the mod starts; after that, an item alerts only for a new kind
of process call. [docs/baseline.md](docs/baseline.md) breaks the 438-mod scan down.

## Setting it up

rim-sentinel runs on Linux and macOS. It does not run on Windows itself, because it locks each
run with `fcntl`, which Windows lacks; under WSL 2 it runs as it does on Linux.

You need:

- Python 3.11 or later. rim-sentinel uses only the standard library. macOS's own `python3` is
  3.9, too old.
- The .NET 10 SDK, or a later SDK beside the .NET 10 runtime. The SDK builds the scanner and the
  canary, and the .NET 10 runtime runs the scanner.
- `curl` and `unzip`. The build fetches the framework build of
  [DepotDownloader](https://github.com/SteamRE/DepotDownloader) 3.4.0 from its GitHub release
  and checks it against a pinned SHA-256. DepotDownloader fetches each version's files with
  Steam's anonymous login, so no Steam account signs in.
- A [Steam Web API key](https://steamcommunity.com/dev/apikey), used only to list new and
  updated Workshop items. Steam gives keys only to accounts that are not limited, which means at
  least US$5 spent on the account.

Supabase is optional: see [Without Supabase](#without-supabase).

### Install

```bash
git clone https://github.com/beverage/rim-sentinel
cd rim-sentinel
deploy/setup.sh
```

`deploy/setup.sh` does the rest on the machine that will run the scans:

1. It finds Python 3.11 or later and a dotnet with the .NET 10 runtime, and says what to install
   when one is missing. `PYTHON` and `DOTNET` name ones that are not on `PATH`.
2. It builds the scanner, the canary and DepotDownloader into `build/` (`deploy/build.sh`).
3. It writes the settings file, `~/.config/rim-sentinel/env` (mode 600), and asks for the Steam
   key with the typing hidden. `--key-file FILE` reads the key from a file instead. Data goes to
   `~/.local/share/rim-sentinel`, or `--data DIR`.
4. It runs the self-test.
5. It schedules runs: a systemd user timer where systemd runs (Linux), otherwise a line in your
   crontab every 30 minutes (macOS). `--no-schedule` leaves that out.

It ends by printing the commands for a run by hand, the status and the live feed. Run it again
after a `git pull`: it rebuilds, keeps your settings and schedules again.

On macOS, cron is kept out of `~/Documents`, `~/Desktop` and `~/Downloads`: clone somewhere else,
or the scheduled runs fail (the setup warns when it sees one of those).

Settings live in `~/.config/rim-sentinel/env`, one `KEY=VALUE` per line. Paths in that file must
be absolute, since `~` is not expanded there. [Data and settings](#data-and-settings) lists the
ones a new install sets.

### First run

The schedule starts the first run on its own. To run by hand, from the clone:

```bash
export PYTHONPATH=src                         # or run each command as `uv run rim-sentinel ...`
python3 -m rim_sentinel baseline --top 200    # optional, see below
python3 -m rim_sentinel run
```

An item rim-sentinel has not seen before is a [baseline](#what-a-version-goes-through), so the
first update it sees after that is the first one compared in full. `baseline --top 200` queues
the current version of the 200 most subscribed items, so their next updates are compared from the
start. Each version costs one or two Steam logins at least `LOGIN_GAP_S` (10 seconds) apart, so
200 items take more than one 25-minute run. How far back the first poll reads, and where it
resumes after local state is lost, is in [docs/operations.md](docs/operations.md#the-first-poll).

### Without Supabase

rim-sentinel keeps everything it needs in `state.sqlite` in the data folder, and every check
works from it alone. With no `SUPABASE_URL` set, each run logs that nothing was sent and carries
on, and the repost check compares a new item only with the items in local state. Only the `sync`,
`sizes` and `reconcile` commands need Supabase. Read results in the [live feed](#the-live-feed),
with `rim-sentinel status` and `rim-sentinel report`, in the day's digest in `reports/` and the
files in `alerts/`, or with `sqlite3` on the database (tables `items`, `versions` and `events`).

### Running on a schedule

`deploy/setup.sh` schedules runs. Where systemd runs, a user timer starts a run 5 minutes after
the last one ends, so runs never overlap, and gives each run 25 minutes. On macOS, or Linux
without systemd, a crontab line starts one every 30 minutes, and a run that finds another still
going exits. [docs/operations.md](docs/operations.md#running-on-a-schedule) has the units and the
crontab line for setting it up by hand, and `deploy/deploy.sh` for installing on another machine
over SSH.

### Alerts

Each alert is written to a file in `alerts/` and listed in the day's digest. To be told about
one as it happens, set `ALERT_CMD` in the env file to a command that sends it on, such as a
script that posts to a Discord webhook or sends mail. It runs with the alert file's path as its
last argument.

### Commands

```
rim-sentinel run [--budget-min 25]   self-test, poll, compare Steam with Supabase once a day, read
                                     creators' Steam names and unread descriptions' links, scan
                                     the queue, read missing About.xml
                                     files, send to Supabase
                                     with a record of the run, write today's digest
rim-sentinel poll [--since-hours 2]  queue versions uploaded since the checkpoint
rim-sentinel reconcile               queue each item's current version on Steam where Supabase
                                     holds an older one
rim-sentinel scan [--budget-min M] [--limit N]
rim-sentinel baseline --top N        queue the current version of the N most subscribed items
rim-sentinel about [--limit N]       read About.xml for versions scanned before it was read
rim-sentinel rescan ITEM...          scan each item's newest version again, after a rule change
rim-sentinel bundle ITEM [--hcontent H] [--manifest FILE] [--build YYYYMMDD] [--bytecode]
                                     compare a bundled Python with upstream (below)
rim-sentinel sync                    send finished versions, events, run records and creators'
                                     names to Supabase
rim-sentinel names [--limit 1000]    read the Steam names of creators never read or read over a
                                     week ago (a run does this too)
rim-sentinel links [--about] [--budget-min M] [--limit N]
                                     read the description links of items seen before links were
                                     kept; with --about, read their About.xml again too
rim-sentinel sizes [--dry-run]       fill file_size for versions Supabase holds without one
rim-sentinel selftest                scan the canary; exit 3 unless it trips what it should
rim-sentinel report [--day YYYY-MM-DD]
rim-sentinel status
```

### Data and settings

All data lives in one folder: `RIM_SENTINEL_DATA`, else `~/.local/share/rim-sentinel`. Settings
come from the environment, then `~/.config/rim-sentinel/env` (or the file `RIM_SENTINEL_ENV`
names). A new install sets these:

| Name | Meaning |
|---|---|
| `STEAM_API_KEY` or `STEAM_API_KEY_FILE` | Steam Web API key, for QueryFiles |
| `ALERT_CMD` | run with each alert file's path as its last argument |
| `SUPABASE_URL`, `SUPABASE_SECRET_KEY` | optional: the project holding the `mods` and `sentinel` schemas |
| `RIM_SENTINEL_DATA` | the data folder, when not the default |

[docs/operations.md](docs/operations.md#the-data-folder) lists what the folder holds and every
other setting: login spacing, download limits, the bundle check's time limit, the units a run
yields to, and tool paths.

## Checking a bundled Python

A bundled interpreter is an alert, and it leaves thousands of files the scanner does not read.
`rim-sentinel bundle ITEM` compares each of them with what upstream published, using only the
SHA-1 the Steam manifest gives for each file, so nothing of the mod is downloaded. Packages are
compared with their PyPI wheels, the interpreter and standard library with the
python-build-standalone build or python.org's embeddable package, a PyInstaller app's standard
library modules with CPython's source compiled for that version, and the Windows C runtime with
Microsoft's SDK package on NuGet. Each upstream archive is checked against the hash its index
publishes.

The result is printed and kept in `bundles/ITEM_MANIFEST.json`. Three lists in it are what to
read: files that differ from upstream; startup files no upstream archive put there (`*.pth`,
`sitecustomize.py` and the like, which Python reads as it starts); and every other file no
upstream archive put there. Only a Windows interpreter can be checked so far.

A run checks the bundle of every version it scans that ships a Python interpreter, not only the
first, because an update that edits a module inside the bundle gains no capability. It raises a
**bundle** alert for files the item's last check did not report.
[docs/bundle-check.md](docs/bundle-check.md) has the full matching rules, the files counted
apart, and how a check that runs out of time is retried.

## Keeping a record in Supabase

Supabase is optional (see [Without Supabase](#without-supabase)). With it, rim-sentinel keeps
two schemas in one project, so its record outlasts the machine that runs it:

- `mods`: what each item and upload says about itself, such as titles, About.xml fields, sizes,
  capability keys and the namespaces its assemblies define. Only what a mod or Steam publishes
  goes here, so it doubles as a mod database.
- `sentinel`: what rim-sentinel suspects and when it was watching. Each event gets a row with
  one plain sentence on what it means, which can be shown to anyone; the evidence behind it,
  read out of the mod's code, is the part to keep private. Each run gets a row too, and a view
  lists the stretches no run read.

Decisions about an alert (cleared, escalated, who was told) are not stored anywhere by
rim-sentinel. Row-level security is on in both schemas with no policies, so only the secret key
and project members can read them.

To set it up, run `sql/mods-schema.sql` and then `sql/sentinel-schema.sql` in the project's SQL
editor, add `mods` and `sentinel` to the Data API's exposed schemas, and set `SUPABASE_URL` and
`SUPABASE_SECRET_KEY`. Both files are safe to run again: on a project made from an older copy
they add only what it lacks. Until a schema is set up, runs log why and keep what would go there
for a later send. [docs/supabase.md](docs/supabase.md) describes every table and column.

## The live feed

```bash
PYTHONPATH=src python3 -m rim_sentinel.console
```

serves a page at `http://127.0.0.1:5310/` listing each version rim-sentinel has finished, newest
first, with what it gained over the item's previous version. Tabs pick out alerts, gains, new mods,
first-seen items and versions with nothing new. It shows one window of time, the last 24 hours by
default, with the window's counts and a bar chart above the list. It reads Supabase when
`SUPABASE_URL` and `SUPABASE_SECRET_KEY` are set, and otherwise `state.sqlite`, in which case it
runs on the machine that runs the scans. The server listens on loopback only.
[docs/live-feed.md](docs/live-feed.md) has what each tab means, how the window and its chart work,
how the two sources differ and the options.

## Limits

What rim-sentinel does not see. [docs/limits.md](docs/limits.md) explains each one.

- The creator-files match trusts the account: someone who holds an author's account can make a
  new item's keys read as the creator's own.
- Files skipped by extension, such as images and sound, are never read. A payload hidden in one
  is found only through the code that loads it.
- 7z, rar and tar archives, and the archives of Nuitka, py2exe and cx_Freeze apps, are not
  opened.
- Code inside a zip is reported like code beside it, so a mod that moves an interpreter into a
  zip, or out of one, reads as no change.
- Scripts a mod ships are recorded by file name and read only for mining strings, so a script
  changed under the same name reads as no change. That is why shipping an interpreter is an
  alert.
- A script host is keyed by engine, so once a mod has been reported for hosting PowerShell, a
  change to the script it runs reads as no change.
- Python code is read as bytes, so a string it builds at run time, or keeps compressed or
  encoded, is not seen.
- Creating a COM object by name is not an alert: `WScript.Shell` is a review finding, and
  `MSScriptControl.ScriptControl` is not flagged.
- `Process.Start` given a fixed `http` or `https` address, and `Application.OpenURL`, are not
  process calls, though a file path passed to `OpenURL` opens through the OS.
- Renaming alone does not trip the obfuscation check.
- An item first seen more than 7 days after Steam published it is a baseline, so something
  hostile already in the version rim-sentinel first sees is caught only by the alert tier.

## Tests

```bash
uv run pytest       # or, with pytest installed: python3 -m pytest
```

The tests need no network, no .NET and no Steam key, and take a few seconds. The self-test
(`rim-sentinel selftest`) is the check that needs the built scanner.

## How it is built

rim-sentinel is written with [Claude Code](https://claude.com/claude-code). Its rules were
tuned against the [438-mod scan](docs/baseline.md) and are held in place by the canary, which
every run checks, and by the tests in `tests/`.

## License

MIT. See [LICENSE](LICENSE).
