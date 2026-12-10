# The 438-mod baseline

The scan of installed mods that rim-sentinel's rules were tuned against, and the reason it
compares each update with the item's last version. The scan ran on 2026-12-09 under that day's
rules; rule classes added since (mining strings, script hosts, bundle checks, creator-files) are
not counted in it.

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
libraries and raise nothing (known libraries are cleared by exact SHA-256, as the scan step in
[docs/pipeline.md](pipeline.md) describes).
