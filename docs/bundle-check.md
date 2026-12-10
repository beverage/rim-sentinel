# Checking a bundled Python

The full rules of the bundle check. The [README](../README.md#checking-a-bundled-python) has the
summary.

## Comparing with upstream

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
version; one over 300 MB, or one that unpacks to more than 4 GB, is left unchecked. Its file
hashes are kept under `upstream/` in the data folder, so checking the same packages again
downloads nothing. The result is printed and kept in `bundles/ITEM_MANIFEST.json`. Three lists
in it are what to read: files that differ from upstream; startup files no upstream archive put
there (`*.pth`, the embeddable build's `python3XY._pth`, `sitecustomize.py`,
`usercustomize.py`), which Python reads when it starts and a `.pth` line beginning with `import`
runs; and every other file no upstream archive put there.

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

## In each run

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
