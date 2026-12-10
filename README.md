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

1. **Poll.** `IPublishedFileService/QueryFiles` lists items by last update. The order is only
   rough, so each poll reads back an hour past its checkpoint. That listing leaves out any item
   not updated since it was published, so each poll also reads the listing by publication date
   to the same point, which is how new mods are found. A version is the item's
   `hcontent_file`, the id of its depot manifest: a new value is a new upload.
2. **List.** [DepotDownloader](https://github.com/SteamRE/DepotDownloader) fetches the version's
   file list (path, size, SHA-1) with an anonymous Steam login, without the content.
3. **Read About.xml**, when it differs from the last version's: packageId, name, author,
   supported game versions, dependencies.
4. **Fetch the code only.** Images, sound, fonts, text, source files, archives other than zips
   and build folders (`.git`, `obj`, `.vs`, `.idea`, `node_modules`) are skipped. If every
   remaining file matches the last version's by SHA-1, nothing is downloaded and the last result
   carries over; an update that only changes art costs one login and no download, except in a
   1.7 mod whose art is baked into `Assets.zip`, where a new texture is a new zip and so a new
   download of the code and the zip. Otherwise the code files are fetched, assemblies first, up
   to 400 MB, and then the zips, each up to 64 MB, in what is left. A zip left out by either
   limit is a review-tier `archive` finding.
5. **Open the zips.** Each zip is moved out of the mod, and its entries that would have been
   fetched had they sat loose are written in its place, a folder named after it
   (`Hosting/Host.zip/_engine/python311.dll`), so the scan reads them as the mod's own files. The
   `.dds.split` pieces, `bake.manifest` and `textures.info` that 1.7's uploader packs into
   `Assets.zip` are skipped too, so a 1.7 mod's `Assets.zip` costs its download and nothing more.
   Zips inside zips are opened three deep. Nothing is run and nothing is written outside the
   zip's folder; a name the zip repeats goes to a numbered folder beside it under the same name
   (`Host.zip.~0/1/_engine/python311.dll`). Entries are copied whole while the version has bytes
   left of its 400 MB; one whose header claims more than is left keeps only its first 4 KB, so
   the scan still sees its name and what kind of file it is. Places where code could sit unread
   are `archive` findings: an alert for an encrypted entry, an entry compressed with a method
   Python cannot read (zstd before Python 3.14), a zip nested deeper and more than 20,000 entries
   to write, since honest mods have no reason for any of them; for review, an entry past the 400
   MB, a damaged entry (kept as far as it read), an entry whose path climbs out of the zip and a
   file that is not a readable zip.

   A PyInstaller app, loose or from a zip, is opened the same way: a program carrying
   PyInstaller's archive keeps its place, and the archive's entries are written beside it under
   a folder named after it (`Host.exe.pyinstaller/`): a one-file build's `python311.dll`, the
   entry script as `main.pyc`, and each module it imports as `PYZ.pyz/launcher.pyc`. Code entries
   are written as the marshal data they are, so the scan reads their strings; only the archives'
   tables are read as marshal data, by a reader that refuses anything but strings, numbers and
   lists. An encrypted PYZ (PyInstaller before 6.0 with `--key`) is an alert; a damaged entry is
   for review. Each entry written whole is hashed as it is written, for the bundle check.
6. **Scan.** `scanner/` (mod-scan) reads every assembly's type and member references, P/Invoke
   imports, string literals and resources with System.Reflection.Metadata, and decodes every
   method body. Nothing is loaded or run. Scripts (`.ps1`, `.py`, `.bat` and the rest) and Python
   code (`.pyc`, and the modules laid out from a PyInstaller app) are read as text, up to 8 MB
   each, for cryptocurrency mining strings, UTF-16 included.
7. **Compare.** Findings become coarse keys such as `network|System.Net.Http.HttpClient`,
   `native|P/Invoke kernel32` or `url|example.com`, so an ordinary update reads as no change.
   Because network keys are by type, calls that send data out (a request body, an upload, a
   socket send, a mail) also get `network-upload|<type>`, and a method that both reads local
   files and sends data gets `file-upload|<type>`. A mod that only downloaded with `HttpClient`
   and starts posting with it is then a gain. A key class added by a later rule set is not
   counted as gained against a version scanned before it existed.
   A version raises:
   - an **alert** for an alert-tier key it gained, or holds on first sight: any process call
     (starting, killing or listing processes, directly or through P/Invoke) other than opening a
     fixed web address, a bundled
     interpreter (Python, Node.js, Java, Perl, Ruby, PHP) or script host library, a script host
     run in the game's own process (PowerShell, IronPython, IronRuby, JavaScript, ClearScript,
     JScript.NET, Lua, Python through pythonnet, C# scripting), whether the code calls it,
     references its types, compiles it in, or names it in a string to load by reflection, a
     webhook URL, browser or Discord token paths, Windows DPAPI, cryptocurrency mining strings
     (the stratum protocol's scheme and method names, miner programs, the big pools) in an
     assembly, a script or Python code, an
     executable named as an image or text file, and an assembly whose metadata the scanner
     cannot read to the end (a mod can craft one to stop a scanner short of its code, so the scan
     reads on past the bad part and reports it);
   - **first-code** when the last version shipped no .dll or .exe and this one does;
   - **gain** for review-tier keys the last version lacked (network, sending data, native code,
     loading assemblies from bytes, registry, and the rest of the 30 alert and review classes);
   - **new-host** and **new-assembly** for URL hosts and assembly names it did not have;
   - **repost** when an item Steam published at most 7 days before this, its first version,
     shares its packageId, or a namespace its assemblies define types in, with an older item by
     another Steam account. A repost keeps its original's code, and a malicious one is a known
     mod with a payload added under a new account; continuations and forks match too, so this is
     never an alert, and each key names the other item. Namespaces of the game, of the libraries
     mods bundle (Harmony, MonoMod, Mono.Cecil, Newtonsoft, Unity and the like) and any namespace
     three or more other creators ship are left out. The match reads the items rim-sentinel has
     scanned, from local state and Supabase, so a repost of a mod it never saw goes unnoticed.
   - **creator-files** when such a first version would report a key, and every file behind
     that key has the same SHA-1 as a file in an older item by the same Steam account: an
     author splitting a mod in two, or uploading it again. A review key moves here from the
     **gain**; an alert key stays an alert and its alert names the older item too. Each key
     names the item that holds its files. The creator's items rim-sentinel has scanned are
     read from local state; the rest are listed through Steam's `GetUserFiles` and read from
     their current manifests, one login each, at most `SIBLING_MAX` items per version, the
     titles most like the new item's first. A manifest read this way is kept under
     `siblings/`, so a second new item by the same author costs no login for it.

   An item seen for the first time is a baseline: only its alerts count, unless Steam published
   the item at most 7 days before the version's upload. Then its review-tier keys raise a
   **gain** too, since a malicious mod is as likely to be uploaded new as to arrive in an
   update, and a new mod has no last version to gain over. A version that ships a
   Python interpreter is also compared with upstream, and raises a **bundle** alert for files
   that differ from upstream or that no upstream archive put there, when the item's last check
   did not already report them (see [Checking a bundled Python](#checking-a-bundled-python)).
8. **Report.** Alerts are written to `alerts/` and handed to `ALERT_CMD` when one is set. Each
   run rewrites the day's digest in `reports/`.
9. **Store.** Each finished version is sent to a `mods` schema in Supabase when one is set up
   (below). Alerts and events are never sent; they stay on the machine that found them.

Every run starts by scanning a canary mod (`scanner/canary/`): a dll that references every
flagged API and string and calls none of them, laid out with a gated folder, a disguised binary,
a fake ELF, a fake Python binary, a stand-in PowerShell SDK, a PowerShell script, a UTF-16
PowerShell script naming a mining pool, a zip holding a fake Python runtime and an entry whose
path climbs out, and a fake PyInstaller app holding a Python runtime and a module naming a miner.
The self-test opens the zip and the app as a version's are, in a copy. Its calls into script
hosts go to empty stand-in types (`scanner/canary/stubs/`), one per engine. Nine malformed
assemblies (`scanner/canary/crafted/`) each try to stop the scan or hide what it finds: a type
nested in itself, a type reference scoped to itself, a type specification that holds itself and a
signature that nests 200,000 types deep each lead a reader into recursion until the process dies;
a negative switch count and a negative stream count each break an allocation; a P/Invoke entry
that does not decode sits on a method that is not P/Invoke; a string heap entry whose length runs
past the heap's end sits ahead of a shell command, after a process call was found; and an entry
whose length stays inside the heap hides the webhook address after it from a walk of the heap.
Where a bad part of the metadata is in a method, the method starts a shell command after it, and
the scan must find it there. A tenth, well formed, holds a signature of 4,096 bytes, the deepest
the scanner decodes, whose last parameter must be read for the call to count as opening a web
address, so a host whose stack cannot decode it fails the self-test. The run stops with an alert
unless the canary trips all 30 alert and review classes, finds each script host by call, by type
reference and in the stand-in SDK, finds the Python runtime inside the zip and inside the app,
finds the mining strings in the script and in the app's module, reports the PowerShell cmdlet,
the host named in a string and the Visual Basic process call, and reads each malformed assembly
to its finding.

## Why updates are compared, not judged alone

Before the first poll, the scanner read 438 installed mods: 176,035 files and 2,362 assemblies.
97 of them had a review or alert finding, every one for an ordinary reason. 29 carried only an
older Harmony build, whose MonoMod internals load assemblies from bytes and change memory
protection. 23 carried only loose files such as build scripts. The other 45 had their own code or
a library doing what mods do: usage counters, log uploaders, multiplayer networking, mod loaders,
"open folder" buttons, native calls in performance mods. A mod that has always talked to GitHub
is not news. A texture pack whose update starts calling `HttpClient` is.

Sending data is rarer than using the network. Of the 26 installed mods with network code, 14
send data out, and 2 read local files and send them from one method: a profiler uploading its
report and a troubleshooting log publisher.

Every process call is an alert, because any other check can be routed around through a program
the mod starts. In the same installed mods that puts 19 in the alert tier, 7 of them only in
copies the game never loads (a `Source/bin` build, a bundled library). Most open a folder, a file
or a web page, or restart the game; the rest are development tools, a multiplayer host process
and the Lua interpreter MoonSharp's `os.execute`. A mod alerts on first sight and then only for a
new kind of process call. Older Harmony builds (2.0 to 2.2) run one system command to learn the
OS; every copy of them in these mods matched an official NuGet build, so they are known
libraries and raise nothing.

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
after a `git pull`: it rebuilds, keeps your settings and schedules again. It holds the run lock
while it builds, so it stops if a run is going and a run that comes due waits for the next turn.
Everything is kept in `state.sqlite` in the data folder, so nothing else needs setting up.

On macOS, cron is kept out of `~/Documents`, `~/Desktop` and `~/Downloads`: clone somewhere else,
or the scheduled runs fail (the setup warns when it sees one of those).

Settings live in `~/.config/rim-sentinel/env`, one `KEY=VALUE` per line; the full list is under
[Data and settings](#data-and-settings). Paths in that file must be absolute, since `~` is not
expanded there.

### First run

The schedule starts the first run on its own. To run by hand, from the clone:

```bash
export PYTHONPATH=src                         # or run each command as `uv run rim-sentinel ...`
python3 -m rim_sentinel baseline --top 200    # optional, see below
python3 -m rim_sentinel run
```

The first poll reads the last 3 hours of uploads: it starts 2 hours back, and every poll also
reads the hour before where it starts, which overlaps the poll before it. With Supabase set up,
a poll that finds no checkpoint in local state (as after a reboot clears a folder in memory)
starts where the newest run record there ends instead, at most 30 days back, and that run also
compares each item's current version on Steam with the newest one Supabase holds and queues any
that differ (see
[The sentinel schema](#the-sentinel-schema)). An item rim-sentinel has not seen before is a
baseline (step 7 above), so the first update it sees after that is the first one compared in
full. `baseline --top 200` queues the current version of the 200 most subscribed items, so their
next updates are compared from the start. Each version costs one or two Steam logins at least
`LOGIN_GAP_S` (10 seconds) apart, so 200 items take more than one 25-minute run.

### Without Supabase

rim-sentinel keeps everything it needs in `state.sqlite` in the data folder: every item, every
version with its capability keys and About.xml fields, and every event. That file is its
database, and every check described above works from it alone. With no `SUPABASE_URL` set, each
run logs `supabase: not configured (SUPABASE_URL, SUPABASE_SECRET_KEY); nothing sent` and carries
on. The repost check then compares a new item only with the items in local state.

Only the `sync`, `sizes` and `reconcile` commands need Supabase. Read results in the
[live feed](#the-live-feed), which reads the state file when no Supabase is set up, with
`rim-sentinel status` and `rim-sentinel report`, from the day's digest in `reports/` and the
files in `alerts/`, or with `sqlite3` on the database itself (tables `items`, `versions` and
`events`).

### Running on a schedule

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
file holds a `DOTNET=` line with the path of `dotnet`. A run started while another still holds the lock prints
`another rim-sentinel command holds the lock; nothing done` and exits.

### Alerts

Each alert is written to a file in `alerts/` and listed in the day's digest. To be told about
one as it happens, set `ALERT_CMD` in the env file to a command that sends it on, such as a
script that posts to a Discord webhook or sends mail. It runs with the alert file's path as its
last argument.

### Commands

```
rim-sentinel run [--budget-min 25]   self-test, poll, compare Steam with Supabase once a day, scan
                                     the queue, read missing About.xml files, send to Supabase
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
rim-sentinel sync                    send finished versions, events and run records to Supabase
rim-sentinel sizes [--dry-run]       fill file_size for versions Supabase holds without one
rim-sentinel selftest                scan the canary; exit 3 unless it trips what it should
rim-sentinel report [--day YYYY-MM-DD]
rim-sentinel status
```

### Data and settings

All data lives in one folder: `RIM_SENTINEL_DATA`, else `~/.local/share/rim-sentinel`. It
holds `state.sqlite`, `run.log`, `reports/`, `alerts/`, `bundles/` and `upstream/` (bundle checks
and the upstream file hashes they read), `siblings/` (manifests of creators' older items) and a
work folder per version, deleted after each scan. Each event in `state.sqlite` keeps its own
evidence (see [The sentinel schema](#the-sentinel-schema)); a `flagged/` folder from an older
rim-sentinel is read once, when the events it belongs to are sent, and can be deleted after. A
folder in memory, such as one under `/dev/shm` on Linux, spares an SD card, but a reboot clears
it: with Supabase set up, each item is then compared with its last version there and the watch
resumes from the last run recorded there, and without Supabase every item starts over as first
seen.

Settings come from the environment, then `~/.config/rim-sentinel/env` (or the file
`RIM_SENTINEL_ENV` names):

| Name | Default | Meaning |
|---|---|---|
| `STEAM_API_KEY` or `STEAM_API_KEY_FILE` | none | Steam Web API key, for QueryFiles |
| `ALERT_CMD` | none | run with each alert file's path as its last argument |
| `SUPABASE_URL`, `SUPABASE_SECRET_KEY` | none | the project holding the `mods` schema |
| `SUPABASE_ENV` | none | another KEY=VALUE file to read those two from |
| `LOGIN_GAP_S` | 10 | seconds between DepotDownloader logins |
| `CAP_MB` | 400 | most code bytes fetched per version, zips and what is taken out of them included |
| `ARCHIVE_MB` | 64 | largest zip fetched and opened; 0 skips zips as before |
| `SIBLING_MAX` | 3 | most manifests of a creator's other items read to explain a new item's keys; 0 reads only local state |
| `BUNDLE_MIN` | 15 | most minutes one bundle check spends fetching from upstream; 0 turns the check off in runs |
| `YIELD_TO` | none | systemd user units, separated by spaces; a timer run due while one of them runs is skipped (cron runs ignore it) |
| `DOTNET`, `DEPOTDOWNLOADER`, `MODSCAN`, `KNOWN`, `CANARY` | see `config.py` | tool paths |

## Checking a bundled Python

An alert for a bundled interpreter leaves thousands of files the scanner does not read.
`rim-sentinel bundle ITEM` compares them with what upstream published, using only the SHA-1 the
Steam manifest gives for each file, so nothing of the mod is downloaded. A runtime is found by
its `python3XY.dll` or `lib/python3.X/os.py` (never one inside `site-packages` or inside another
runtime's folder), or by a `site-packages` folder, and checked in two parts:

- each package named by a `*.dist-info` or `*.egg-info` folder against its PyPI wheel for the
  runtime's Python version and platform, or against its sdist when PyPI has no such wheel;
- the interpreter and standard library against the python-build-standalone build named by the
  runtime's `BUILD` file, whose date is found by hashing dates until one matches; or, for a
  Windows runtime with no `BUILD` file, against python.org's embeddable package of the version
  its `python3XY.dll` carries (python.org writes it into the version resource). That is the
  build PyInstaller copies and Python's own embeddable package is. Names are matched without
  regard to case, as Windows matches them (`VCRUNTIME140.dll` is the package's
  `vcruntime140.dll`);
- a PyInstaller app's `base_library.zip`, the standard library modules Python needs to start,
  which PyInstaller compiles on the build machine, so no upstream archive holds it. Its modules
  are read while a scan's download is at hand, without unmarshalling them (`pycode.py`), and
  compared with CPython's source of the interpreter's version from python.org (checked against
  the MD5 and size python.org lists), compiled at each optimisation level. Two builds of one
  source then match apart from file names and line numbers, so the zip counts as identical when
  every module matches at one level. The compiler is that release, fetched with uv; uv lacks
  some releases (3.11.0, for one), and then the closest release of the same minor version
  compiles it, and a module whose instructions alone differ, every name, constant and variable
  matching, is put down to the compiler and counted apart. A module that differs otherwise, or
  that no standard library holds, is listed under the zip's path. The app's PYZ archive, which
  holds every other module it imports, is compared the same way, but only its members with a
  standard library name: the rest are the app's own code and its packages, which are counted and
  left to the scan. PyInstaller stores those members with no `.pyc` header, so the Python that
  compiled them is read from the PYZ's own header in the app. A PYZ goes with the runtime in its
  app (a one-file build) or in a folder beside it (`_internal/`). uv keeps its Pythons under
  `python/` in the data folder. `rim-sentinel bundle` downloads nothing of the mod, so it lists
  the zip;
- the Universal C Runtime beside a Windows interpreter (`ucrtbase.dll` and its
  `api-ms-win-*.dll` forwarders), which PyInstaller copies from the Windows SDK on the machine
  that built the app, against Microsoft's own package of that SDK on NuGet
  (`Microsoft.Windows.SDK.CPP`, its `Redist/*/ucrt/DLLs` folder). The SDK version is the file
  version in the mod's `ucrtbase.dll`, and the package is checked against the SHA-512 NuGet's
  catalog publishes for it. A copy taken from a Windows install instead carries Windows' own
  build number, which names no SDK package, so it is listed.

The platform comes from the names of compiled extension modules (`.cp312-win_amd64.pyd`,
`.cpython-312-x86_64-linux-gnu.so`). A Windows runtime with none is taken as x64, and its
interpreter is then also compared with the 32-bit and ARM builds, keeping whichever matches. A
package on a platform still unknown is not compared with its sdist when PyPI has only wheels
built for named platforms, since its compiled files would all show as foreign.

Each upstream archive is checked against the SHA-256 its index publishes (python.org publishes
only an MD5 and a size for older releases, and those are checked instead; NuGet publishes a
SHA-512), read in memory and never extracted; the SDK package is about 150 MB, read once per SDK
version; one over 300 MB, or one that unpacks to more than 4 GB, is left unchecked. Its file hashes are kept under `upstream/`
in the data folder, so checking the same packages again downloads nothing. The result is
printed and kept in `bundles/ITEM_MANIFEST.json`. Three lists in it are what to read: files that
differ from upstream; startup files no upstream archive put there (`*.pth`, the embeddable
build's `python3XY._pth`, `sitecustomize.py`, `usercustomize.py`), which Python reads when it
starts and a `.pth` line beginning with `import` runs; and every other file no upstream archive
put there.

Some files never match an archive and are counted apart:

- Bytecode caches (`__pycache__/*.pyc`). Python rewrites a cache, with its own folder's path
  inside, whenever it runs from a folder other than the one the cache was compiled in, so a
  bundle whose author ran it carries caches that differ from upstream's. `--bytecode` downloads
  just those caches (a few MB) and reads each one's 16-byte header: a timestamp or checked-hash
  cache is used only while it agrees with its `.py`, and one with no `.py` beside it is never
  imported, but an unchecked-hash cache runs its own code whatever its `.py` says, so those
  are listed.
- Package records in `*.dist-info` (`RECORD`, `INSTALLER`, `METADATA`, licence files and other
  text, and the same for a package built from source), which the installer writes. Code in such
  a folder is listed instead.
- Console launchers: an `.exe` or a file with no extension directly in `bin/` or `Scripts/`,
  which the installer builds per entry point. Each one differs, so they stay unchecked; a mod
  that runs one should be read by hand. Anything else in those folders is listed.
- Markers harmless by content: empty files, uv's `EXTERNALLY-MANAGED` text, and a `BUILD` file
  holding the date its hash gave.
- Interpreter files, when no upstream build could be named for them: a Linux or macOS
  interpreter, or a Windows one with neither a `BUILD` file nor a python.org version in its
  `python3XY.dll`.

Without `--manifest`, the command logs in to Steam once for the manifest and holds the run lock
while it downloads upstream archives, which for a large bundle takes minutes; a timer run that
starts meanwhile does nothing. `--bytecode` costs one more login and also holds the lock. Only a
Windows interpreter can be checked so far. The command reads only the manifest, so it cannot
read a `python3XY.dll`'s or `ucrtbase.dll`'s version, and a python.org build or an SDK C runtime
is compared only in a run, which has the download at hand; nor does the command see into zips
or PyInstaller apps.

### In each run

A run checks the bundle of every version it scans whose findings include a Python interpreter,
not only the version that first shipped one: an update that edits a module inside the bundle
gains no capability, so the capability comparison does not report it. The check reads the
manifest the scan already listed and the `.pyc` headers from the files the scan already
downloaded, so it costs no extra Steam login.

Each item keeps a record, `bundles/ITEM.last.json`, of the files its checks have reported. A
**bundle** alert lists the files a check finds that the record does not hold, or holds with
another SHA-1: files that differ from upstream, startup files no upstream archive put there,
unchecked-hash caches, and every other file no upstream archive put there. The alert file ends
in `-bundle.md`, and the day's digest has a section for these alerts.

A check stops fetching after `BUNDLE_MIN` minutes or at the end of the run's budget, whichever
comes first. PyPI's release listing and python-build-standalone's checksum list are fetched on
every check, so whatever is not compared by then waits for a later run; the archives already
hashed are not downloaded again. A check that did not reach every archive it needed withholds
the files no archive put there, since the packages it did not compare would show all their
files that way. Its input (the manifest rows and the `.pyc` headers) is kept in
`bundles/pending/`, and each later run checks it again after its scan, with no Steam login. A
check that has not completed after 24 tries is dropped and listed in the day's digest, with what
it could not compare. A check that raises an error is logged, kept and retried the same way, and
costs the version nothing: the version is recorded before its bundle is checked, and the item's
record is written after its alert, so an alert that failed is raised again by the retry.

The log line for each check also says when an interpreter could not be compared (Python's own
embeddable build has no `BUILD` file, for one), since its files are then counted apart and never
alerted on, and how many `.pyc` caches the size cap kept from being read.

## The mods schema

rim-sentinel can keep a record of every item and version it reads in Supabase, which also gives
a mod database built from what each upload says about itself. `sql/mods-schema.sql` creates:

- `mods.items`: one row per Workshop item, with its title, creator's Steam id, dates and newest
  version;
- `mods.versions`: one row per upload, with its About.xml fields, file counts, size in bytes
  (`file_size`, as Steam's listing gave it when the version was queued), a digest of its code
  files, its capability keys and the namespaces its assemblies define types in, and when its
  scan reached the table (`synced_at`, set by a trigger on insert and on a new scan). The live
  feed reads new rows by `synced_at`, so a version sent long after its scan still reaches it;
  without the column it reads by scan time;
- `mods.packages`: a view listing every item that declares each packageId. Continuations and
  re-uploads share packageIds, so one packageId can have several items.

Only what a mod or Steam publishes goes there. Subscriber counts change constantly and are left
out; what rim-sentinel suspects goes to the `sentinel` schema below. Row-level security is on
with no policies, so only the secret key and project members can read it.

To set it up, run the file in the project's SQL editor, then add `mods` to the Data API's exposed
schemas and save. The file can be run again: on a project made from an older copy it adds the
columns and the trigger that copy lacked. Until both are done, runs log why and keep every version
for a later send.

The file is safe to run again: it only adds what an older schema lacks. `file_size` came after
the first versions were sent; `rim-sentinel sizes` fills it in for those, from local state, else
from Steam's current record of the item, which can size only the item's current version.
`namespaces` came later still: versions sent before it hold none until a rescan, and until it
exists, runs and the live feed skip the repost check against Supabase and say why.

## The sentinel schema

What rim-sentinel suspects, and when it was watching, go to a second schema in the same project,
so they outlast a reboot of the machine that runs it. `sql/sentinel-schema.sql` creates:

- `sentinel.events`: one row per event (alert, gain, new host, new assembly, first code, repost,
  bundle), with its level, the rule set that raised it, its keys and one plain sentence on what
  it means (`summary`). Nothing in a row is read out of the mod's code beyond its file names and
  the web hosts it names, so these rows can be shown to anyone.
- `sentinel.evidence`: the findings behind each event, one row per hit: the member, the method
  it sits in, the strings beside it and the file. For a key at alert level that is every hit, up
  to 200; for any other key, the first 3. This is the part to keep private.
- `sentinel.runs`: one row per run, with the stretch of Steam's listing its poll read
  (`covered_from` to `covered_to`), how it ended, whether the self-test passed, what it queued
  and scanned, and the commit deployed.
- `sentinel.coverage_gaps`: a view of the stretches no run read.

Decisions about an alert (cleared, escalated, who was told) are not stored anywhere by
rim-sentinel. Events of one version and kind merge into one row per rule set, so a later bundle
check of the same version adds to its row; a rescan under new rules adds a row beside the old.

An event is sent after its version, which it refers to. To set it up, run the file after
`sql/mods-schema.sql`, then add `sentinel` to the Data API's exposed schemas and save. Until then
versions are still sent, and events and run records wait.

**Downtime.** A run that finds no local checkpoint resumes from the end of the newest stretch in
`sentinel.runs`, at most 30 days back. The first run after that, and one run a day, also compares
each item's current version on Steam with the newest version `mods.items` holds and queues any
that differ, which covers a queue the reboot lost. What no backfill can recover: Steam lists only
an item's current version, so a version uploaded and replaced while nothing was watching is never
seen. A capability gained across the gap still shows, against the version before it. A poll that
runs out of pages before reaching its checkpoint says so and records how far back it read, so the
rest stays visible as a gap.

## The live feed

```bash
PYTHONPATH=src python3 -m rim_sentinel.console
```

serves a page at `http://127.0.0.1:5310/` listing each version rim-sentinel has finished, newest
first: what it gained over the item's previous version (worked out with the scanner's own
comparison, so a row says what the scan said), and its capabilities, assemblies and About.xml
fields on request. Filters pick out alerts, gains, new mods, first-seen items and versions with
nothing new. New and First seen are a state a mod's first version carries beside its level: New
when Steam published the mod at most 7 days before that upload, First seen when the mod is older
and rim-sentinel is meeting it for the first time, usually through an update. A first version
with an alert or a gain reads, for example, Alert and New, and is listed under both tabs. The
server listens on loopback only and answers only requests addressed to localhost.

It reads one of two sources, every 30 seconds (`--interval`):

- **Supabase**, when `SUPABASE_URL` and `SUPABASE_SECRET_KEY` are set, from the settings file or
  the file `--env` or `SUPABASE_ENV` names. The secret key stays in the server.
- **The state file**, `state.sqlite` in `RIM_SENTINEL_DATA`, when no Supabase setting is given at
  all, or with `--local`. A Supabase setting given without the rest stops the feed instead. The
  file is opened read-only for each read, so the scanner goes on writing it meanwhile; run the
  feed on the machine that runs the scans.

The state file is read as the rows `sync` would send, so for a version both sources hold, the
page shows the same row. Supabase can also hold versions sent from another machine, and the state
file can be ahead on titles and publication times until the next run sends them.

The repost check behind a new item's first version compares only with the items its source
holds. `--port` and `--backlog` (versions loaded at start, default 500) change the rest.

## Limits

- The creator-files match trusts the account. An attacker who holds an author's account and
  updates an older item before publishing a new one with the same files gets the new item's keys
  reported as the creator's own; the older item's update raises its own events only if
  rim-sentinel watched it. Files inside a zip are never matched, since a manifest lists the zip
  and not what it holds, and the live feed, which rebuilds events from Supabase, shows these keys
  as a gain: Supabase keeps no per-file hashes.
- Files skipped by extension are never read. A payload hidden in a `.png` is found only through
  the loader that reads it, which the scan flags in the assembly that holds it. The same holds
  inside a zip, and for a zip past `ARCHIVE_MB` or the version's cap, which is a review finding
  and not opened. 7z, rar and tar archives are not opened at all, so opening zips widens what
  the scan reads without closing that door.
- Code inside a zip is reported like code beside it, by file name, so a mod that moves its
  interpreter into a zip, or out of one, reads as no change. The first version scanned under
  these rules that carries code in a zip reports what the zip held as gained, all at once: for a
  mod whose zips hold a Python runtime and a full .NET runtime, that was 5 alert keys and some
  270 review keys, most of them from Microsoft's own runtime files. A bundled Python inside a zip
  or a PyInstaller app is compared with upstream in a run, from the hashes taken as it was laid
  out; an entry past the version's cap is not hashed, so not compared.
- Scripts a mod ships (`.py`, `.js`, `.ps1` and the rest) are recorded by file name and read only
  for mining strings. A script changed under the same name reads as no change, which is why
  shipping an interpreter is an alert. Python code is read as bytes, so a string it builds at
  run time, or keeps compressed or encoded, is not seen. 7z and rar archives, and the archives
  of other app bundlers (Nuitka, py2exe, cx_Freeze), are not opened. A bundled Python is the exception: its files are compared with upstream on every
  scanned version. A version that changes only files skipped by extension (`pyvenv.cfg`, say)
  or beyond `CAP_MB` matches its predecessor's code, is carried, and is not checked. A `.pyc`
  beyond `CAP_MB` is not downloaded, so its header is not read. The process check names an
  interpreter only when its name is written out in the code.
- A script host is keyed by engine, so once a mod has been reported for hosting PowerShell, an
  update that changes the script it runs, in a string or in a file beside it, reads as no
  change. PowerShell run in-process needs no `powershell.exe`, so its cmdlets
  (`Invoke-Expression`, `Invoke-WebRequest`, `Start-Process`, `Add-Type` and others) count as
  shell strings. A COM object created by name can start a process (`WScript.Shell`) or run
  VBScript in-process (`MSScriptControl.ScriptControl`), and creating one is not an alert: the
  name `WScript` is a shell string, for review, and `MSScriptControl` is not flagged.
- `Application.OpenURL` is a note, not a process call, though a file path passed to it opens
  through the OS. So is `Process.Start` given only a fixed `http` or `https` address, loaded by
  the instruction just before the call, with no branch landing on the call: that opens the
  browser the same way. An address built at run time, read from a field, followed by anything
  else, or chosen on one path of a branch (`p ?? "https://..."`) is a process call.
- Renaming alone does not trip the obfuscation check: obfuscators are found by the marker types
  they leave.
- Steam limits logins per address. A version costs one or two anonymous logins, spaced
  `LOGIN_GAP_S` apart; a refused login ends the run, and the queue waits for the next one.
- Known libraries are cleared by exact SHA-256 (`scanner/known.txt`, built by
  `scanner/known-from-nuget.sh` from official NuGet packages), never by name.
- A version is judged against its predecessor. A mod that shipped something hostile in its
  first upload raises only what its alert tier catches.

## Tests

```bash
uv run pytest       # or, with pytest installed: python3 -m pytest
```

The tests need no network, no .NET and no Steam key, and take a few seconds. The self-test
(`rim-sentinel selftest`) is the check that needs the built scanner.

## How it is built

rim-sentinel is written with [Claude Code](https://claude.com/claude-code). Its rules were
tuned against the 438-mod scan above and are held in place by the canary, which every run
checks, and by the tests in `tests/`.

## License

MIT. See [LICENSE](LICENSE).
