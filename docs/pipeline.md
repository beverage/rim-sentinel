# What a version goes through

Every step of a run in full. The [README](../README.md#what-a-version-goes-through) has the summary.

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

   Known libraries are cleared by exact SHA-256 (`scanner/known.txt`, built by
   `scanner/known-from-nuget.sh` from official NuGet packages), never by name.
7. **Compare.** Findings become coarse keys such as `network|System.Net.Http.HttpClient`,
   `native|P/Invoke kernel32` or `url|example.com`, so an ordinary update reads as no change.
   Because network keys are by type, calls that send data out (a request body, an upload, a
   socket send, a mail) also get `network-upload|<type>`, and a method that both reads local
   files and sends data gets `file-upload|<type>`. A class that reads who the player is (user or
   machine name, device ID, MAC address, Steam ID, name or auth ticket) and sends data gets
   `identity-send|<what it read>`, and one that reads the game log or saves and sends gets
   `log-send|game log` or `log-send|saves`; a class counts as reading what it reaches through
   the assembly's own calls, two calls deep. These are signs to read the class, since a static
   read cannot follow the value to the send. An event for either also says whether the mod's
   Steam description and the description in its About.xml mention collecting or sending data
   (telemetry, analytics, usage data, uploads, a Steam ID and the like): the event's
   `disclosure` lists each topic with the words around it, and its summary ends with one
   sentence on it. A mod that says nothing in either place is the one to read first. A denial
   ("no telemetry") is marked `denied` and the sentence says the text denies it. The check matches
   English words, so a mention is not proof of honest disclosure, a support line such as "upload
   your log" counts as one, and a description mostly in another script is reported as not checked. For it, About.xml is downloaded with every version whose code
   changed. A mod that only downloaded with `HttpClient`
   and starts posting with it is then a gain. A key class added by a later rule set is not
   counted as gained against a version scanned before it existed.
   A version raises:
   - an **alert** for an alert-tier key it gained, or holds on first sight: any process call
     (starting, killing or listing processes, directly or through P/Invoke) other than opening a
     fixed web address, a bundled
     interpreter (Python, Node.js, Java, Perl, Ruby, PHP) or script host library, a script host
     run in the game's own process (PowerShell, IronPython, IronRuby, JavaScript, ClearScript,
     JScript.NET, Lua, Python through pythonnet, C# scripting), whether the code calls it,
     references its types, compiles it in, or names it in a string to load by reflection,
     elevation (the `runas` verb, the SYSTEM account, an administrator run level or manifest,
     changing permissions or a token's privileges) and persistence (a scheduled task, a Run key,
     startup folder or login item, a service, a .NET startup hook or profiler), each keyed by
     kind and found in an assembly, a script or a manifest, a
     webhook URL, browser or Discord token paths, Windows DPAPI, cryptocurrency mining strings
     (the stratum protocol's scheme and method names, miner programs, the big pools) in an
     assembly, a script or Python code, an
     executable named as an image or text file, and an assembly whose metadata the scanner
     cannot read to the end (a mod can craft one to stop a scanner short of its code, so the scan
     reads on past the bad part and reports it);
   - **first-code** when the last version shipped no .dll or .exe and this one does;
   - **gain** for review-tier keys the last version lacked (network, sending data, native code,
     loading assemblies from bytes, registry, and the rest of the 34 alert and review classes);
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
   did not already report them (see [Checking a bundled Python](bundle-check.md)).
8. **Report.** Alerts are written to `alerts/` and handed to `ALERT_CMD` when one is set. Each
   run rewrites the day's digest in `reports/`.
9. **Store.** When Supabase is set up, each finished version is sent to the `mods` schema and
   each event, with the findings behind it, to the `sentinel` schema (see
   [docs/supabase.md](supabase.md#the-sentinel-schema)).
