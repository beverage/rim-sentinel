// mod-scan: list what each mod's code can reach (network, processes, native code, code
// loaded at runtime, secrets and identity), plus suspicious strings, embedded payloads and
// files that are not what their extension says. Reads file bytes and .NET metadata only:
// nothing is loaded or run, so it is safe to point at untrusted mods.
//
// Usage: mod-scan [--out <dir>] [--known <file>] <root>...
// A root holding About/About.xml is one mod; any other root is a folder of mods (a Workshop
// content folder, a game's Mods folder). --out writes findings.jsonl and report.md there.
// --known names assemblies by exact SHA-256 ("<sha256> <label>" per line, # comments), such as
// official Harmony builds: a match is reported as that library and not scanned. Never match
// a library by its name; anyone can name a dll 0Harmony.
//
// Tiers: alert (no honest mod should need it; the 2026-12-09 baseline of 438 mods found it only
// in the canary, one of our test builds and MoonSharp's Lua os.execute), review (honest uses
// exist, so a person reads the context), note (common and harmless alone; kept so a later
// version can be compared).
//
// Every folder is read, not only the ones LoadFolders.xml loads by default: a gated folder's
// assemblies load only while its IfModActive holds, which makes it a place to hide one.
//
// Metadata that cannot be read to the end is an alert (unreadable), and the scan reads on past
// the bad part: a mod can craft it to stop a scanner short of the code that matters.
//
// Positive control: canary/ builds a dll that trips every class, canary/crafted writes malformed
// assemblies the scan must read past, and canary/build.sh lays them out as a mod. A run that does
// not flag the canary proves nothing about the others.

using System.Globalization;
using System.Text.Json;

string outDir = null;
var roots = new List<string>();
var known = new Dictionary<string, string>();
for (int i = 0; i < args.Length; i++)
{
    if (args[i] == "--out" && i + 1 < args.Length) outDir = args[++i];
    else if (args[i] == "--known" && i + 1 < args.Length)
    {
        foreach (var line in File.ReadAllLines(args[++i]))
        {
            var t = line.Trim();
            if (t.Length == 0 || t.StartsWith('#')) continue;
            var sp = t.IndexOf(' ');
            known[t[..sp].ToLowerInvariant()] = t[(sp + 1)..].Trim();
        }
    }
    else roots.Add(args[i]);
}
if (roots.Count == 0) { Console.Error.WriteLine("usage: mod-scan [--out <dir>] [--known <file>] <root>..."); return 2; }

CultureInfo.DefaultThreadCurrentCulture = CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
var clock = System.Diagnostics.Stopwatch.StartNew();
var mods = new List<ModInfo>();
foreach (var root in roots)
{
    if (!Directory.Exists(root)) { Console.Error.WriteLine($"no such folder: {root}"); return 2; }
    if (Mods.FindAbout(root) != null) mods.Add(Mods.Read(root));
    else foreach (var d in Directory.GetDirectories(root).OrderBy(x => x, StringComparer.Ordinal)) mods.Add(Mods.Read(d));
}

var scanner = new Scanner(known);
var findings = new List<Finding>();
foreach (var mod in mods)
    foreach (var path in Mods.Files(mod.Dir))
    {
        var rel = Path.GetRelativePath(mod.Dir, path);
        void Keep(Finding f) => findings.Add(f with { Mod = mod.Label, File = rel, InAssemblies = Mods.InAssemblies(rel) });
        // A file that stops the scan keeps what it gave before, and the files after it are still
        // read. A file this machine cannot read, or a machine out of memory, stops the run, to be
        // tried again.
        try { foreach (var f in scanner.ScanFile(path)) Keep(f); }
        catch (Exception e) when (e is not IOException and not UnauthorizedAccessException and not OutOfMemoryException)
        {
            Keep(new Finding(Classes.Unreadable, "file does not scan", null, AssemblyScan.Describe(e)));
        }
    }

var report = Report.Build(roots, mods, findings, scanner, clock.Elapsed);
if (outDir != null)
{
    Directory.CreateDirectory(outDir);
    File.WriteAllLines(Path.Combine(outDir, "findings.jsonl"), findings.Select(f => JsonSerializer.Serialize(f)));
    File.WriteAllText(Path.Combine(outDir, "report.md"), report);
    Console.WriteLine($"wrote {Path.Combine(outDir, "report.md")} and findings.jsonl ({findings.Count} findings)");
}
else Console.Write(report);
return 0;
