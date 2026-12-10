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
// Positive control: canary/ builds a dll that trips every class, and canary/build.sh lays it
// out as a mod. A run that does not flag the canary proves nothing about the others.

using System.Collections.Immutable;
using System.Globalization;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;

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
        foreach (var f in scanner.ScanFile(path))
        {
            var rel = Path.GetRelativePath(mod.Dir, path);
            findings.Add(f with { Mod = mod.Label, File = rel, InAssemblies = Mods.InAssemblies(rel) });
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

record Finding(string Tier, string Class, string What, string Where, string Context)
{
    public string Mod { get; init; }
    public string File { get; init; }
    public string Assembly { get; init; }
    public bool InAssemblies { get; init; }  // under a folder named Assemblies: what the game itself loads
}

record ModInfo(string Dir, string Name, string PackageId)
{
    public string Label => $"{Name} [{Path.GetFileName(Dir)}]";
}

static class Mods
{
    static readonly HashSet<string> SkipDirs = new() { ".git", "obj", ".vs", ".idea", "node_modules" };

    public static string FindAbout(string dir)
    {
        var about = Directory.GetDirectories(dir).FirstOrDefault(d => Path.GetFileName(d).Equals("About", StringComparison.OrdinalIgnoreCase));
        return about == null ? null : Directory.GetFiles(about).FirstOrDefault(f => Path.GetFileName(f).Equals("About.xml", StringComparison.OrdinalIgnoreCase));
    }

    public static bool InAssemblies(string rel) =>
        rel.Split('/', '\\').SkipLast(1).Any(seg => seg.Equals("Assemblies", StringComparison.OrdinalIgnoreCase));

    public static ModInfo Read(string dir)
    {
        string name = null, pid = null;
        var about = FindAbout(dir);
        if (about != null)
        {
            try
            {
                // Untrusted XML: no DTDs, no external resolution, first values only.
                var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null };
                using var r = XmlReader.Create(about, settings);
                while (r.Read() && (name == null || pid == null))
                {
                    if (r.NodeType != XmlNodeType.Element || r.Depth != 1) continue;
                    if (r.LocalName == "name" && name == null) name = r.ReadElementContentAsString().Trim();
                    else if (r.LocalName == "packageId" && pid == null) pid = r.ReadElementContentAsString().Trim();
                }
            }
            catch (XmlException) { }
        }
        if (string.IsNullOrEmpty(name)) name = Path.GetFileName(dir);
        if (name.Length > 80) name = name[..80];
        return new ModInfo(dir, name, pid);
    }

    public static IEnumerable<string> Files(string dir)
    {
        var stack = new Stack<string>();
        stack.Push(dir);
        while (stack.Count > 0)
        {
            var d = stack.Pop();
            string[] files, dirs;
            try { files = Directory.GetFiles(d); dirs = Directory.GetDirectories(d); }
            catch (Exception) { continue; }
            foreach (var f in files.OrderBy(x => x, StringComparer.Ordinal)) yield return f;
            foreach (var sub in dirs)
            {
                if (SkipDirs.Contains(Path.GetFileName(sub))) continue;
                if (new DirectoryInfo(sub).LinkTarget != null) continue;  // a link inside a mod
                stack.Push(sub);
            }
        }
    }
}

sealed class Scanner
{
    public int Files, Assemblies, DistinctAssemblies, UndecodableMethods, KnownCopies;
    readonly Dictionary<string, List<Finding>> cache = new();  // by sha256
    readonly Dictionary<string, string> known;
    public Scanner(Dictionary<string, string> known) { this.known = known; }

    // A binary under one of these names is pretending to be data.
    static readonly HashSet<string> DataExt = new()
    {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".dds", ".psd", ".tga", ".xml", ".txt", ".json", ".md", ".ogg",
        ".wav", ".mp3", ".ttf", ".otf", ".csv", ".html", ".css", ".yml", ".yaml", ".ini", ".cfg", ".svg", ".pdf",
    };
    // Renamed copies the game never loads (it loads *.dll from Assemblies/).
    static readonly Regex BackupExt = new(@"\.(bak|old|orig|backup|disabled|off|prev|tmp)$|\.dll\.[^.\\/]+$", RegexOptions.IgnoreCase);

    static readonly HashSet<string> CodeExt = new() { ".dll", ".exe" };
    static readonly HashSet<string> NativeExt = new() { ".so", ".dylib", ".bundle", "" };
    static readonly HashSet<string> ScriptExt = new()
    {
        ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".command",
        ".sh", ".py", ".lnk", ".scr", ".msi", ".jar", ".apk", ".reg", ".applescript", ".scpt",
    };
    static readonly HashSet<string> ArchiveExt = new() { ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".xz", ".bz2" };
    // A general-purpose interpreter's executable or runtime library. A mod that ships one gives
    // every other mod a way to run code this scanner does not read.
    static readonly Regex Interpreter = new(
        @"^(?:(python[\d.]*w?(?:\.exe)?|python\d+\.dll|libpython[\d.]+\.(?:so[\d.]*|dylib))" +
        @"|(node(?:\.exe)?|libnode\.(?:dll|dylib|so[\d.]*))" +
        @"|(javaw?(?:\.exe)?|jvm\.dll|libjvm\.(?:so|dylib))" +
        @"|(perl[\d.]*(?:\.exe)?|perl5\d+\.dll)" +
        @"|(ruby(?:\.exe)?|[\w-]*ruby\d+\.dll|libruby[\d.]*\.(?:so[\d.]*|dylib))" +
        @"|(php(?:-cgi|-win)?(?:\.exe)?|php\d(?:ts)?\.dll)" +
        // In-process hosts: libraries that run scripts inside the game's own process.
        @"|(System\.Management\.Automation\.dll|Microsoft\.PowerShell\.[\w.]+\.dll|pwsh(?:\.exe)?|powershell(?:_ise)?\.exe)" +
        @"|(IronPython(?:\.[\w.]+)?\.dll|ipyw?(?:32|64)?\.exe)" +
        @"|(IronRuby(?:\.[\w.]+)?\.dll)" +
        @"|(Microsoft\.Scripting(?:\.Metadata)?\.dll|Microsoft\.Dynamic\.dll)" +
        @"|(Jint\.dll|NiL\.JS\.dll|YantraJS[\w.]*\.dll|JavaScriptEngineSwitcher\.[\w.]+\.dll|ChakraCore\.dll|libChakraCore\.(?:so|dylib))" +
        @"|(ClearScript[\w.\-]*\.dll)" +
        @"|(MoonSharp\.Interpreter\.dll|NLua\.dll|KeraLua\.dll|Neo\.Lua\.dll|UniLua\.dll|KopiLua\.dll|x?lua[\d.]*\.dll|lib(?:x)?lua[\d.]*\.(?:so[\d.]*|dylib)|lua(?:jit)?[\d.]*(?:\.exe)?)" +
        @"|(Microsoft\.CodeAnalysis\.(?:CSharp\.|VisualBasic\.)?Scripting\.dll|Mono\.CSharp\.dll)" +
        @"|(Python\.Runtime\.dll)" +
        @"|(Microsoft\.JScript\.dll))$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly string[] Languages =
    {
        "Python", "Node.js", "Java", "Perl", "Ruby", "PHP",
        "PowerShell", "IronPython", "IronRuby", "DLR", "JavaScript", "ClearScript", "Lua", "C# script", "Python.NET", "JScript",
    };

    static Finding BundledInterpreter(string path, string kind)
    {
        var m = Interpreter.Match(Path.GetFileName(path));
        if (!m.Success) return null;
        int g = Enumerable.Range(1, Languages.Length).First(i => m.Groups[i].Success);
        return new Finding("alert", "bundled-interpreter", $"{Languages[g - 1]} interpreter", null, kind);
    }

    public IEnumerable<Finding> ScanFile(string path)
    {
        Files++;
        var ext = Path.GetExtension(path).ToLowerInvariant();
        byte[] head = new byte[4];
        long length;
        try
        {
            using var fs = File.OpenRead(path);
            length = fs.Length;
            if (length >= 4) fs.ReadExactly(head);
        }
        catch (Exception) { yield break; }

        bool pe = length >= 4 && head[0] == 'M' && head[1] == 'Z';
        bool elf = length >= 4 && head[0] == 0x7F && head[1] == 'E' && head[2] == 'L' && head[3] == 'F';
        uint be = (uint)(head[0] << 24 | head[1] << 16 | head[2] << 8 | head[3]);
        bool macho = length >= 4 && be is 0xFEEDFACE or 0xFEEDFACF or 0xCEFAEDFE or 0xCFFAEDFE || (be == 0xCAFEBABE && ext != ".class");
        bool shebang = length >= 2 && head[0] == '#' && head[1] == '!';

        if (pe)
        {
            var bytes = File.ReadAllBytes(path);
            bool managed = false;
            try { using var r = new PEReader(ImmutableArray.Create(bytes)); managed = r.HasMetadata; }
            catch (BadImageFormatException) { }
            if (BundledInterpreter(path, managed ? "managed (.NET)" : "native Windows") is { } interp) yield return interp;
            if (BackupExt.IsMatch(path))
                yield return new Finding("note", "backup-binary", $"Windows executable named {ext}", null, managed ? "managed (.NET)" : "native");
            else if (DataExt.Contains(ext))
                yield return new Finding("alert", "disguised-binary", $"Windows executable named {ext}", null, managed ? "managed (.NET)" : "native");
            else if (!CodeExt.Contains(ext))
                yield return new Finding("review", "native-binary", $"Windows executable named {ext}", null, managed ? "managed (.NET)" : "native");
            if (managed)
                foreach (var f in ScanAssembly(bytes)) yield return f;
            else if (CodeExt.Contains(ext))
                yield return new Finding("review", "native-binary", "native Windows binary", null, null);
            yield break;
        }
        if (elf || macho)
        {
            var kind = elf ? "ELF (Linux)" : "Mach-O (macOS)";
            if (BundledInterpreter(path, kind) is { } interp) yield return interp;
            yield return DataExt.Contains(ext)
                ? new Finding("alert", "disguised-binary", $"{kind} binary named {ext}", null, null)
                : new Finding("review", "native-binary", NativeExt.Contains(ext) ? $"{kind} binary" : $"{kind} binary named {ext}", null, null);
            yield break;
        }
        if (ScriptExt.Contains(ext) || shebang)
            yield return new Finding("review", "script-file", shebang && !ScriptExt.Contains(ext) ? $"script (#!) named {ext}" : $"{ext} file", null, null);
        else if (ArchiveExt.Contains(ext))
            yield return new Finding("note", "archive", $"{ext} archive", null, null);
        // A script's text, and the bytes of Python code (a .pyc, or a module rim-sentinel laid out
        // from a PyInstaller app), where string constants sit as plain text.
        if (ScriptExt.Contains(ext) || shebang || ext == ".pyc")
            foreach (var f in ScanText(path, ext == ".pyc")) yield return f;
    }

    const int TextCap = 8 << 20;  // bytes of one script or code file read for strings

    static IEnumerable<Finding> ScanText(string path, bool code)
    {
        byte[] bytes;
        try
        {
            using var fs = File.OpenRead(path);
            bytes = new byte[(int)Math.Min(fs.Length, TextCap)];
            fs.ReadExactly(bytes);
        }
        catch (Exception) { yield break; }
        foreach (var hit in Rules.MiningIn(Text(bytes)))
            yield return new Finding("alert", "mining", hit, null, code ? "in Python code" : "in a script");
    }

    // UTF-16 by its byte order mark, or by zero bytes in every other place (PowerShell's editor
    // saves UTF-16 without one); anything else as Latin-1, which keeps ASCII as it is in UTF-8.
    static string Text(byte[] b)
    {
        if (b.Length >= 2 && b[0] == 0xFF && b[1] == 0xFE) return Encoding.Unicode.GetString(b, 2, b.Length - 2);
        if (b.Length >= 2 && b[0] == 0xFE && b[1] == 0xFF) return Encoding.BigEndianUnicode.GetString(b, 2, b.Length - 2);
        int n = Math.Min(b.Length / 2, 512), odd = 0, even = 0;
        for (int i = 0; i < n; i++) { if (b[2 * i + 1] == 0) odd++; if (b[2 * i] == 0) even++; }
        if (n >= 8 && odd > n * 3 / 4 && even < n / 4) return Encoding.Unicode.GetString(b);
        if (n >= 8 && even > n * 3 / 4 && odd < n / 4) return Encoding.BigEndianUnicode.GetString(b);
        return Encoding.Latin1.GetString(b);
    }

    IEnumerable<Finding> ScanAssembly(byte[] bytes)
    {
        Assemblies++;
        var sha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        if (known.TryGetValue(sha, out var lib))
        {
            KnownCopies++;
            return new[] { new Finding("note", "known-library", lib, null, null) { Assembly = lib } };
        }
        if (!cache.TryGetValue(sha, out var list))
        {
            DistinctAssemblies++;
            try { list = AssemblyScan.Run(bytes, sha, this); }
            catch (Exception e) when (e is BadImageFormatException or InvalidOperationException)
            {
                list = new List<Finding> { new("review", "obfuscation", "metadata does not decode", null, e.Message) { Assembly = sha[..12] } };
            }
            cache[sha] = list;
        }
        return list;
    }

    public void CountUndecodable() => UndecodableMethods++;
}

static class AssemblyScan
{
    static readonly Dictionary<ushort, OperandType> Ops = typeof(OpCodes)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Select(f => (OpCode)f.GetValue(null))
        .ToDictionary(o => (ushort)o.Value, o => o.OperandType);

    public static List<Finding> Run(byte[] bytes, string sha, Scanner scanner)
    {
        using var pe = new PEReader(ImmutableArray.Create(bytes));
        var md = pe.GetMetadataReader();
        var sig = new Sig();
        string label = md.IsAssembly
            ? $"{md.GetString(md.GetAssemblyDefinition().Name)} {md.GetAssemblyDefinition().Version} ({sha[..8]})"
            : $"{md.GetString(md.GetModuleDefinition().Name)} (module, {sha[..8]})";

        var found = new List<Finding>();
        var seen = new HashSet<string>();
        void Add(string tier, string cls, string what, string where, string context)
        {
            if (seen.Add($"{cls}|{what}|{where}"))
                found.Add(new Finding(tier, cls, what, where, context) { Assembly = label });
        }

        // 1. Walk every method body: what it calls and which string literals it loads.
        var firstUse = new Dictionary<string, string>();  // string literal -> first method loading it
        var calledRefs = new HashSet<EntityHandle>();
        int undecodable = 0;
        foreach (var mh in md.MethodDefinitions)
        {
            var m = md.GetMethodDefinition(mh);
            var where = Names.Method(md, mh);

            var imp = m.GetImport();
            if (!imp.Module.IsNil)
            {
                var module = md.GetString(md.GetModuleReference(imp.Module).Name);
                var entry = imp.Name.IsNil ? md.GetString(m.Name) : md.GetString(imp.Name);
                Add("review", "native", $"P/Invoke {module}!{entry}", where, null);
                if (Rules.NativeProcess.IsMatch(entry)) Add("alert", "process", $"P/Invoke {module}!{entry}", where, null);
            }
            if (m.RelativeVirtualAddress == 0) continue;

            // arg: a string loaded just before a call; at: the call's offset
            var calls = new List<(EntityHandle h, string arg, int at)>();
            var strings = new List<string>();
            var targets = new HashSet<int>();  // offsets that a branch or switch jumps to
            try
            {
                var il = pe.GetMethodBody(m.RelativeVirtualAddress).GetILReader();
                string loaded = null;  // the string the previous instruction loaded, if it was ldstr
                while (il.RemainingBytes > 0)
                {
                    int at = il.Offset;
                    ushort code = il.ReadByte();
                    if (code == 0xFE) code = (ushort)(0xFE00 | il.ReadByte());
                    if (!Ops.TryGetValue(code, out var ot)) throw new BadImageFormatException($"opcode {code:X}");
                    var before = loaded;
                    loaded = null;
                    switch (ot)
                    {
                        case OperandType.InlineNone: break;
                        case OperandType.ShortInlineBrTarget: { int d = il.ReadSByte(); targets.Add(il.Offset + d); break; }
                        case OperandType.InlineBrTarget: { int d = il.ReadInt32(); targets.Add(il.Offset + d); break; }
                        case OperandType.ShortInlineI: case OperandType.ShortInlineVar: il.ReadByte(); break;
                        case OperandType.InlineVar: il.ReadUInt16(); break;
                        case OperandType.InlineI8: case OperandType.InlineR: il.ReadInt64(); break;
                        case OperandType.InlineSwitch:
                        {
                            // Each target is relative to the end of the whole instruction.
                            int n = il.ReadInt32();
                            var ds = new int[n];
                            for (int k = 0; k < n; k++) ds[k] = il.ReadInt32();
                            foreach (var d in ds) targets.Add(il.Offset + d);
                            break;
                        }
                        case OperandType.InlineString:
                            loaded = md.GetUserString((UserStringHandle)MetadataTokens.Handle(il.ReadInt32()));
                            strings.Add(loaded);
                            break;
                        case OperandType.InlineMethod: case OperandType.InlineField:
                            calls.Add((MetadataTokens.EntityHandle(il.ReadInt32()), code == 0x28 ? before : null, at));  // 0x28: call
                            break;
                        default: il.ReadInt32(); break;
                    }
                }
            }
            catch (Exception e) when (e is BadImageFormatException or ArgumentException or InvalidCastException)
            {
                undecodable++;
                scanner.CountUndecodable();
            }

            foreach (var s in strings) firstUse.TryAdd(s, where);
            string context = Context(strings);
            // Joined, so Process.Start("cmd.exe", "/c ...") reads as one command line.
            bool shell = Rules.ShellMatch(string.Join(" ", strings)).Success;
            string send = null;   // the first call in this method that sends data out
            bool reads = false;   // whether this method also reads local files
            foreach (var (h, arg, at) in calls)
            {
                var target = Resolve(md, sig, h, out var refHandle);
                if (target == null) continue;
                calledRefs.Add(refHandle);
                var (type, member, first) = target.Value;
                var what = $"{Rules.StripGeneric(type)}::{member}";
                // Process.Start(string) handed a fixed web address and nothing else opens the
                // browser, as Application.OpenURL does, and is a note like it. A call that a branch
                // lands on can be reached with another string, as in `p ?? "https://..."`.
                if (type == "System.Diagnostics.Process" && member == "Start" && first == "System.String"
                    && ParamCount(md, sig, refHandle) == 1 && arg != null && !targets.Contains(at)
                    && Rules.WebAddress.IsMatch(arg))
                {
                    Add("note", "open-url", what + " (web address)", where, Clip(arg, 100));
                    continue;
                }
                foreach (var (tier, cls) in Rules.Call(type, member, first))
                {
                    if (cls == "process" && shell) Add("alert", cls, what + " (shell command in the same method)", where, context);
                    else Add(tier, cls, what, where, context);
                }
                if (Rules.ScriptHost(type) is { } engine) Add("alert", "script-host", $"{engine}: {what}", where, context);
                if (send == null && Rules.Sends(type, member)) send = what;
                if (Rules.ReadsLocalFiles(type, member, first)) reads = true;
            }
            // Like the shell check: a file read and a send in one method reads as one upload.
            if (send != null && reads) Add("review", "file-upload", send + " (reads local files in the same method)", where, context);
        }
        if (undecodable > 0) Add("review", "obfuscation", $"IL that does not decode in {undecodable} methods", null, null);

        // 2. References the IL walk did not reach (attributes, ldtoken, a body that failed).
        foreach (var h in md.MemberReferences)
        {
            if (calledRefs.Contains(h)) continue;
            var target = Resolve(md, sig, h, out _);
            if (target == null) continue;
            var what = $"{Rules.StripGeneric(target.Value.type)}::{target.Value.member}";
            foreach (var (tier, cls) in Rules.Call(target.Value.type, target.Value.member, target.Value.first))
                Add(tier, cls, what, "(referenced, no call found)", null);
            if (Rules.ScriptHost(target.Value.type) is { } engine) Add("alert", "script-host", $"{engine}: {what}", "(referenced, no call found)", null);
        }

        // 3. Every string literal in the user-string heap.
        int heap = md.GetHeapSize(HeapIndex.UserString);
        if (heap > 1)
        {
            var us = MetadataTokens.UserStringHandle(1);
            while (!us.IsNil && MetadataTokens.GetHeapOffset(us) < heap)
            {
                var s = md.GetUserString(us);
                firstUse.TryGetValue(s, out var where);
                foreach (var (tier, cls, what) in Rules.String(s))
                    Add(tier, cls, what, where ?? "(string heap)", Clip(s, 100));
                us = md.GetNextHandle(us);
            }
        }

        // 4. Embedded resources.
        var resDir = pe.PEHeaders.CorHeader?.ResourcesDirectory ?? default;
        foreach (var rh in md.ManifestResources)
        {
            var res = md.GetManifestResource(rh);
            if (!res.Implementation.IsNil || resDir.Size == 0) continue;
            var name = md.GetString(res.Name);
            byte[] data;
            try
            {
                var r = pe.GetSectionData(resDir.RelativeVirtualAddress).GetReader();
                r.Offset = checked((int)res.Offset);
                int len = r.ReadInt32();
                data = r.ReadBytes(Math.Min(len, r.RemainingBytes));
            }
            catch (Exception) { Add("review", "obfuscation", $"resource {name} does not read", null, null); continue; }
            if (data.Length >= 2 && data[0] == 'M' && data[1] == 'Z')
                Add("review", "embedded-assembly", $"resource {name} is a Windows executable", null, $"{data.Length:N0} bytes");
            else if (name.Contains("costura", StringComparison.OrdinalIgnoreCase) && name.EndsWith(".compressed", StringComparison.OrdinalIgnoreCase))
                Add("review", "embedded-assembly", $"resource {name} (Costura, deflated)", null, $"{data.Length:N0} bytes");
            else if (data.Length >= 16384 && !Rules.KnownCompressed(data))
            {
                var e = Entropy(data);
                if (e >= 7.5) Add("review", "high-entropy-resource", $"resource {name}", null, $"{data.Length:N0} bytes, {e:F2} bits/byte");
            }
        }

        // 5. Names a compiler would not produce, and obfuscator markers.
        int names = 0, weird = 0;
        void Name(string n) { names++; if (Rules.WeirdName(n)) weird++; }
        // A script host's types defined here (the library itself, or one merged or compiled in,
        // whose calls are then internal) or referenced with no call found above (typeof, dynamic):
        // the first type per engine.
        var hostTypes = new HashSet<(string how, string engine)>();
        void HostType(string how, string type)
        {
            if (Rules.ScriptHost(type) is { } engine && hostTypes.Add((how, engine)))
                Add("alert", "script-host", $"{engine}: {how} {type}", null, null);
        }
        // The namespaces the assembly defines types in, for matching a mod against other items
        // (a repost keeps its original's code). Nested types carry no namespace of their own.
        var namespaces = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var th in md.TypeDefinitions)
        {
            var td = md.GetTypeDefinition(th);
            var n = md.GetString(td.Name);
            if (td.GetDeclaringType().IsNil && md.GetString(td.Namespace) is { Length: > 0 } ns) namespaces.Add(ns);
            Name(n);
            var marker = Rules.ObfuscatorMarker(n);
            if (marker != null) Add("review", "obfuscation", $"type {Names.TypeDef(md, th)} ({marker})", null, null);
            HostType("defines", Names.TypeDef(md, th));
        }
        foreach (var mh in md.MethodDefinitions) Name(md.GetString(md.GetMethodDefinition(mh).Name));
        foreach (var fh in md.FieldDefinitions) Name(md.GetString(md.GetFieldDefinition(fh).Name));
        foreach (var th in md.TypeReferences)
        {
            var marker = Rules.ObfuscatorMarker(md.GetString(md.GetTypeReference(th).Name));
            if (marker != null) Add("review", "obfuscation", $"references {Names.TypeRef(md, th)} ({marker})", null, null);
            HostType("references", Names.TypeRef(md, th));
        }
        if (weird >= 5 && weird * 20 >= names)
            Add("review", "obfuscation", $"{weird} of {names} names unprintable", null, null);
        foreach (var ns in namespaces) Add("note", "namespace", ns, null, null);

        return found;
    }

    static (string type, string member, string first)? Resolve(MetadataReader md, Sig sig, EntityHandle h, out EntityHandle refHandle)
    {
        refHandle = default;
        if (h.Kind == HandleKind.MethodSpecification) h = md.GetMethodSpecification((MethodSpecificationHandle)h).Method;
        if (h.Kind != HandleKind.MemberReference) return null;  // a MethodDefinition is the mod's own code
        refHandle = h;
        var mr = md.GetMemberReference((MemberReferenceHandle)h);
        string type;
        try
        {
            type = mr.Parent.Kind switch
            {
                HandleKind.TypeReference => Names.TypeRef(md, (TypeReferenceHandle)mr.Parent),
                HandleKind.TypeSpecification => md.GetTypeSpecification((TypeSpecificationHandle)mr.Parent).DecodeSignature(sig, null),
                _ => null,
            };
        }
        catch (BadImageFormatException) { return null; }
        if (type == null) return null;
        string first = null;
        if (mr.GetKind() == MemberReferenceKind.Method)
        {
            try { var ms = mr.DecodeMethodSignature(sig, null); if (ms.ParameterTypes.Length > 0) first = ms.ParameterTypes[0]; }
            catch (BadImageFormatException) { }
        }
        return (type, md.GetString(mr.Name), first);
    }

    static int ParamCount(MetadataReader md, Sig sig, EntityHandle h)
    {
        try { return md.GetMemberReference((MemberReferenceHandle)h).DecodeMethodSignature(sig, null).ParameterTypes.Length; }
        catch (BadImageFormatException) { return -1; }
    }

    static string Context(List<string> strings)
    {
        var picked = strings.Where(s => s.Trim().Length >= 3).Distinct().Take(4).Select(s => Clip(s, 60)).ToList();
        return picked.Count == 0 ? null : string.Join(" | ", picked);
    }

    public static string Clip(string s, int n)
    {
        s = s.Replace("\r", "\\r").Replace("\n", "\\n").Replace("\t", "\\t");
        return s.Length <= n ? s : s[..n] + "…";
    }

    static double Entropy(byte[] data)
    {
        var counts = new int[256];
        int n = Math.Min(data.Length, 1 << 20);
        for (int i = 0; i < n; i++) counts[data[i]]++;
        double e = 0;
        foreach (var c in counts) if (c > 0) { double p = (double)c / n; e -= p * Math.Log2(p); }
        return e;
    }
}

static class Rules
{
    static readonly string[] NetPrefixes =
    {
        "System.Net.Http.", "System.Net.Sockets.", "System.Net.WebSockets.", "System.Net.Mail.",
        "System.Net.NetworkInformation.", "System.Net.Security.", "UnityEngine.Networking.",
    };
    static readonly HashSet<string> NetTypes = new()
    {
        "System.Net.WebClient", "System.Net.WebRequest", "System.Net.HttpWebRequest", "System.Net.FtpWebRequest",
        "System.Net.Dns", "System.Net.HttpListener", "System.Net.ServicePointManager", "System.Net.WebProxy",
        "UnityEngine.WWW",
    };
    // A wrapper type no rule names (another library's HTTP helper), caught by its name.
    static readonly Regex NetName = new(@"Http|WebRequest|WebClient", RegexOptions.Compiled);

    public static string StripGeneric(string t) { int i = t.IndexOf('<'); return i < 0 ? t : t[..i]; }

    // In-process script hosts. A host runs code this scanner never reads, kept in a string or a
    // file, and from inside the script it reaches processes, the network and files by name, so
    // nothing in the mod's own assemblies need reference them. Findings name the engine first
    // ("PowerShell: ..."), and a version's key is the engine, not the type. A name ending in a
    // dot is a namespace and matches everything in it; any other name is one type and its nested
    // types (Jurassic's namespace is a word a dinosaur mod could use).
    static readonly (string name, string engine)[] Hosts =
    {
        ("System.Management.Automation.", "PowerShell"), ("Microsoft.PowerShell.", "PowerShell"),
        ("IronPython.", "IronPython"), ("IronRuby.", "IronRuby"), ("Microsoft.Scripting.Hosting.", "DLR"),
        ("Jint.", "JavaScript"), ("Jurassic.ScriptEngine", "JavaScript"), ("Jurassic.Compiler.", "JavaScript"),
        ("NiL.JS.", "JavaScript"), ("YantraJS.", "JavaScript"), ("JavaScriptEngineSwitcher.", "JavaScript"),
        ("Microsoft.ClearScript.", "ClearScript"), ("Microsoft.JScript.", "JScript"),
        ("MoonSharp.Interpreter.", "Lua"), ("NLua.", "Lua"), ("KeraLua.", "Lua"), ("XLua.", "Lua"),
        ("Neo.IronLua.", "Lua"), ("UniLua.", "Lua"), ("KopiLua.", "Lua"),
        ("Python.Runtime.", "Python.NET"),
        ("Microsoft.CodeAnalysis.Scripting.", "C# script"), ("Microsoft.CodeAnalysis.CSharp.Scripting.", "C# script"),
        ("Microsoft.CodeAnalysis.VisualBasic.Scripting.", "C# script"), ("Mono.CSharp.", "C# script"),
    };

    public static string ScriptHost(string type)
    {
        var t = StripGeneric(type);
        foreach (var (name, engine) in Hosts)
            if (t.StartsWith(name, StringComparison.Ordinal)
                && (name.EndsWith('.') || t.Length == name.Length || t[name.Length] == '/'))
                return engine;
        return null;
    }

    // A host named in a string: a type or assembly loaded by reflection, from a path outside the
    // mod (Windows PowerShell's own copy, say), leaves no reference for ScriptHost to find.
    static readonly (Regex pattern, string engine)[] HostNames =
    {
        (new(@"System\.Management\.Automation\b|Microsoft\.PowerShell\.\w", RegexOptions.IgnoreCase | RegexOptions.Compiled), "PowerShell"),
        (new(@"IronPython\.Hosting\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "IronPython"),
        (new(@"Microsoft\.Scripting\.Hosting\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "DLR"),
        (new(@"\bJint\.Engine\b|\bJurassic\.ScriptEngine\b|\bJavaScriptEngineSwitcher\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "JavaScript"),
        (new(@"Microsoft\.ClearScript\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ClearScript"),
        (new(@"Microsoft\.JScript\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "JScript"),
        (new(@"MoonSharp\.Interpreter\.Script\b|\bNLua\.Lua\b|\bXLua\.LuaEnv\b|\bNeo\.IronLua\.Lua\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Lua"),
        (new(@"\bPython\.Runtime\.PythonEngine\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Python.NET"),
        (new(@"Mono\.CSharp\.Evaluator\b|Microsoft\.CodeAnalysis\.(?:CSharp\.|VisualBasic\.)?Scripting\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "C# script"),
    };

    public static IEnumerable<(string tier, string cls)> Call(string type, string member, string first)
    {
        var t = StripGeneric(type);
        var last = t[(t.LastIndexOfAny(new[] { '.', '/' }) + 1)..];

        if (NetTypes.Contains(t) || NetPrefixes.Any(t.StartsWith)) yield return ("review", "network");
        else if (t.StartsWith("Steamworks."))
        {
            if (last.StartsWith("SteamNetworking") || member is "GetAuthSessionTicket" or "GetAuthTicketForWebApi")
                yield return ("review", "network");
            else yield return ("note", "steam");
        }
        else if (!t.StartsWith("RimWorld.") && !t.StartsWith("Verse.") && NetName.IsMatch(last)) yield return ("review", "network");
        if (Sends(type, member)) yield return ("review", "network-upload");

        // Starting, killing or listing processes: an alert on its own, since a mod has little
        // reason to and every other check can be routed around through a process it starts.
        if (t == "System.Diagnostics.Process")
            yield return member is "Start" or "Kill" or "GetProcesses" or "GetProcessesByName" or "GetProcessById" or "set_StartInfo"
                ? ("alert", "process") : ("note", "process-info");
        if (t == "System.Diagnostics.ProcessStartInfo") yield return ("alert", "process");
        if (t == "Microsoft.VisualBasic.Interaction" && member == "Shell") yield return ("alert", "process");

        if (t == "System.Runtime.InteropServices.Marshal")
            yield return member == "GetDelegateForFunctionPointer" ? ("review", "native") : ("note", "interop");
        if (t == "System.Runtime.InteropServices.NativeLibrary") yield return ("review", "native");

        if ((t == "System.Reflection.Assembly" || t == "System.AppDomain") && member == "Load" && first == "System.Byte[]")
            yield return ("review", "load-bytes");
        if (t == "System.Reflection.Assembly" && member is "LoadFrom" or "LoadFile" or "UnsafeLoadFrom")
            yield return ("review", "load-file");
        if (t == "System.Runtime.Loader.AssemblyLoadContext")
        {
            if (member == "LoadFromStream") yield return ("review", "load-bytes");
            else if (member.StartsWith("LoadFrom") || member.StartsWith("LoadUnmanagedDll")) yield return ("review", "load-file");
        }
        if (t.StartsWith("System.Reflection.Emit.")) yield return ("note", "emit");
        if ((t == "System.Linq.Expressions.LambdaExpression" || t == "System.Linq.Expressions.Expression`1") && member == "Compile")
            yield return ("note", "emit");
        if (t is "System.CodeDom.Compiler.CodeDomProvider" or "System.CodeDom.Compiler.CompilerParameters" or "Microsoft.CSharp.CSharpCodeProvider"
            || t.StartsWith("Microsoft.CodeAnalysis."))
            yield return ("review", "compile");

        if (t == "System.Security.Cryptography.ProtectedData") yield return ("alert", "secrets");
        if (t.StartsWith("Microsoft.Win32.Registry")) yield return ("review", "registry");
        if (t == "UnityEngine.GUIUtility" && member == "get_systemCopyBuffer") yield return ("review", "clipboard-read");
        if (t == "System.Windows.Forms.Clipboard" && member.StartsWith("Get")) yield return ("review", "clipboard-read");
        if (t.StartsWith("System.Security.Cryptography.") && member == "CreateDecryptor") yield return ("review", "decrypt");

        if (t == "System.Environment" && member is "get_UserName" or "get_MachineName" or "get_UserDomainName") yield return ("note", "identity");
        if (t == "UnityEngine.SystemInfo" && member is "get_deviceUniqueIdentifier" or "get_deviceName") yield return ("note", "identity");
        if (t == "System.Environment" && member is "GetFolderPath" or "GetEnvironmentVariable" or "GetEnvironmentVariables" or "ExpandEnvironmentVariables")
            yield return ("note", "env-paths");
        if ((t == "System.IO.File" || t == "System.IO.Directory") && member == "Delete") yield return ("note", "file-delete");
        if (t == "UnityEngine.Application" && member == "OpenURL") yield return ("note", "open-url");
    }

    // Calls that send data out: a request body, an upload, a socket send, a mail. Network keys
    // are by type, so without this a mod that downloads with HttpClient and starts posting
    // with it reads as no change. A Stream write on a socket's stream is a call on Stream,
    // indistinguishable from a file write, so TcpClient sends are not seen here.
    public static bool Sends(string type, string member)
    {
        var t = StripGeneric(type);
        if (t.StartsWith("System.Net.Http.") && t.EndsWith("Content") && member == ".ctor") return true;
        if (t == "System.Net.Http.HttpClient" && member is "PostAsync" or "PutAsync" or "PatchAsync") return true;
        if (t == "System.Net.Http.HttpRequestMessage" && member == "set_Content") return true;
        if (t == "System.Net.WebClient" && (member.StartsWith("Upload") || member.StartsWith("OpenWrite"))) return true;
        if (t is "System.Net.WebRequest" or "System.Net.HttpWebRequest" or "System.Net.FtpWebRequest" && member.Contains("GetRequestStream")) return true;
        if (t is "System.Net.Sockets.Socket" or "System.Net.Sockets.UdpClient" && (member.StartsWith("Send") || member.StartsWith("BeginSend"))) return true;
        if (t.StartsWith("System.Net.WebSockets.") && member == "SendAsync") return true;
        if (t == "System.Net.Mail.SmtpClient" && member.StartsWith("Send")) return true;
        if (t == "UnityEngine.Networking.UnityWebRequest" && member is "Post" or "Put" or "set_uploadHandler") return true;
        if (t is "UnityEngine.Networking.UploadHandlerRaw" or "UnityEngine.Networking.UploadHandlerFile" or "UnityEngine.WWWForm" && member == ".ctor") return true;
        return false;
    }

    // Calls that read a local file or list a folder's files. Uploads that read the file
    // themselves (UploadFile, UploadHandlerFile, SendFile) count too.
    public static bool ReadsLocalFiles(string type, string member, string first)
    {
        var t = StripGeneric(type);
        if (t == "System.IO.File" && (member.StartsWith("Read") || member is "OpenRead" or "Open" or "OpenText" or "OpenHandle")) return true;
        if (t == "System.IO.FileInfo" && member is "OpenRead" or "Open" or "OpenText") return true;
        if (t is "System.IO.FileStream" or "System.IO.StreamReader" && member == ".ctor" && first == "System.String") return true;
        if (t is "System.IO.Directory" or "System.IO.DirectoryInfo" && (member.StartsWith("GetFile") || member.StartsWith("EnumerateFile"))) return true;
        if (t == "System.IO.Compression.ZipFile" && member == "CreateFromDirectory") return true;
        if (t == "System.Net.WebClient" && member.StartsWith("UploadFile")) return true;
        if (t == "UnityEngine.Networking.UploadHandlerFile" && member == ".ctor") return true;
        if (t == "System.Net.Sockets.Socket" && member.Contains("SendFile")) return true;
        return false;
    }

    public static readonly Regex Shell = new(
        @"powershell|\bcmd(\.exe)?\s+/[ck]\b|/bin/(ba|z)?sh\b|\bbash\s+-c\b|\bcurl\s+-|\bwget\s+http|chmod\s+\+?[0-7x]|osascript|schtasks|LaunchAgents|crontab|\breg(\.exe)?\s+add\b|certutil|bitsadmin|mshta|rundll32|regsvr32|xattr\s+-d" +
        @"|\bpython[\d.]*w?(\.exe)?\s+-[cm]\b|\bpython[\d.]*w?\.exe\b|\bnode(\.exe)?\s+-e\b|\bnode\.exe\b|\bjavaw?(\.exe)?\s+-jar\b|\bjavaw?\.exe\b" +
        @"|\bperl(\.exe)?\s+-e\b|\bruby(\.exe)?\s+-e\b|\bphp(\.exe)?\s+-r\b|\b[cw]script(\.exe)?\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    // An http(s) address made only of the characters a URL may hold. Opening one hands it to the
    // browser, never to a shell, and with no space or quote it can carry no second argument.
    public static readonly Regex WebAddress = new(
        @"^https?://[A-Za-z0-9.-]+(?::\d+)?(?:[/?#][A-Za-z0-9\-._~!$&()*+,;=:@%/?#]*)?\z", RegexOptions.Compiled);
    // PowerShell run in-process takes no powershell.exe: what gives it away is the cmdlets. Tried
    // only when Shell finds nothing, so a string matching both reports Shell's match, the text
    // its shell-string key is made from.
    public static readonly Regex Cmdlets = new(
        @"Invoke-Expression|\biex\b|Invoke-WebRequest|\biwr\s|Invoke-RestMethod|Start-Process|Add-Type|\.DownloadString\(|-EncodedCommand|-ExecutionPolicy\s+Bypass|Set-MpPreference",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    public static Match ShellMatch(string s) => Shell.Match(s) is { Success: true } m ? m : Cmdlets.Match(s);
    // Native entry points that start a process: Win32, the C runtime, POSIX.
    public static readonly Regex NativeProcess = new(
        @"^(CreateProcess\w*|ShellExecute\w*|WinExec|_?w?system|_?w?popen|_?w?spawn\w*|_?w?exec[lv]\w*|posix_spawn\w*|v?fork)$",
        RegexOptions.Compiled);
    static readonly Regex Exfil = new(@"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/services", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex SecretPath = new(
        @"Local Storage[\\/]leveldb|Login Data|Web Data|[\\/]Cookies\b|wallet\.dat|\bssfn|loginusers\.vdf|[\\/]\.ssh\b|\bid_rsa\b|tdata[\\/]|keychain-db|\bMetaMask\b|\bExodus[\\/]|Electrum[\\/]wallets",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    // Cryptocurrency mining: the stratum protocol's scheme and method names, miner programs and the
    // big pools. None of these is in any of the 1,844 assemblies of 326 local mods (2026-12-10).
    // RandomX, Monero's algorithm, is left out: "randomX" is a common variable name.
    static readonly Regex Mining = new(
        @"stratum\+(tcp|ssl|tls)://|\bmining\.(subscribe|authorize|submit|notify|set_difficulty|extranonce)\b|\bxmrig|\bcryptonight|nicehash|supportxmr|moneroocean|nanopool\.org|2miners\.com|hashvault\.pro|minexmr|unmineable|herominers|c3pool|f2pool|antpool|viabtc|slushpool|braiins",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex OddHost = new(
        @"pastebin\.com|hastebin|paste\.ee|transfer\.sh|ngrok|anonfiles|gofile\.io|catbox\.moe|\bfile\.io\b|mega\.nz|bit\.ly/|tinyurl\.com|iplogger|grabify|ipify\.org|ip-api\.com|ifconfig\.me|checkip\.",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex ApiByName = new(
        @"^(System\.Diagnostics\.Process|System\.Net\.(WebClient|Http\.HttpClient|HttpWebRequest|Sockets)|System\.Reflection\.Assembly)\b|^(kernel32|ntdll|libc|libSystem)(\.dll|\.dylib|\.so)?$|^(VirtualAlloc|VirtualProtect|CreateRemoteThread|WriteProcessMemory|LoadLibrary[AW]?|GetProcAddress|dlopen|dlsym|mprotect|mmap)$",
        RegexOptions.Compiled);
    static readonly Regex Url = new(@"https?://([A-Za-z0-9.\-]+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex Ip = new(@"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])", RegexOptions.Compiled);
    static readonly Regex Base64 = new(@"^[A-Za-z0-9+/\r\n]{300,}={0,2}$", RegexOptions.Compiled);

    // Each mining string in a whole file's text, once.
    public static IEnumerable<string> MiningIn(string text) =>
        Mining.Matches(text).Select(m => m.Value.ToLowerInvariant()).Distinct().Take(20);

    public static IEnumerable<(string tier, string cls, string what)> String(string s)
    {
        if (Exfil.IsMatch(s)) yield return ("alert", "exfil-endpoint", Exfil.Match(s).Value);
        if (SecretPath.IsMatch(s)) yield return ("alert", "secret-path", SecretPath.Match(s).Value);
        if (Mining.Match(s) is { Success: true } mm) yield return ("alert", "mining", mm.Value.ToLowerInvariant());
        if (ShellMatch(s) is { Success: true } sm) yield return ("review", "shell-string", sm.Value);
        foreach (var (pattern, engine) in HostNames)
            if (pattern.Match(s) is { Success: true } hm) yield return ("alert", "script-host", $"{engine}: {hm.Value}");
        if (OddHost.IsMatch(s)) yield return ("review", "suspicious-host", OddHost.Match(s).Value);
        if (ApiByName.IsMatch(s)) yield return ("review", "api-by-name", s);
        foreach (Match m in Ip.Matches(s))
        {
            var o = Enumerable.Range(1, 4).Select(i => int.Parse(m.Groups[i].Value)).ToArray();
            if (o.Any(x => x > 255) || o.All(x => x < 10) || (o[0] < 10 && o[3] == 0)) continue;  // versions, not addresses
            if (o[0] is 0 or 127 or 10 or 255 || (o[0] == 192 && o[1] == 168) || (o[0] == 172 && o[1] is >= 16 and <= 31)) continue;
            yield return ("review", "raw-ip", m.Value);
        }
        foreach (var host in Url.Matches(s).Select(m => m.Groups[1].Value.ToLowerInvariant()).Distinct())
            yield return ("note", "url", host);
        if (s.Length >= 300 && Base64.IsMatch(s) && s.Any(char.IsDigit) && s.Any(char.IsLower) && s.Any(char.IsUpper))
            yield return ("review", "long-base64", $"{s.Length} chars");
    }

    public static bool WeirdName(string n) =>
        n.Length == 0 || n.Any(c => char.IsControl(c) || char.GetUnicodeCategory(c) is UnicodeCategory.Format
            or UnicodeCategory.PrivateUse or UnicodeCategory.Surrogate or UnicodeCategory.OtherNotAssigned or UnicodeCategory.SpaceSeparator);

    static readonly string[] Markers =
    {
        "ConfusedBy", "Dotfuscator", "BabelObfuscator", "ObfuscatedByGoliath", "SmartAssembly", "Xenocode",
        "CryptoObfuscator", "ObfuscatedByAgile", "Eazfuscator", "ZYXDNGuarder", "DNGuard", "NETReactor", "Beds-Protector",
    };
    public static string ObfuscatorMarker(string name) => Markers.FirstOrDefault(m => name.Contains(m, StringComparison.OrdinalIgnoreCase));

    public static bool KnownCompressed(byte[] d)
    {
        if (d.Length < 4) return false;
        uint be = (uint)(d[0] << 24 | d[1] << 16 | d[2] << 8 | d[3]);
        return be is 0x89504E47 /* PNG */ or 0x504B0304 /* zip */ or 0x4F676753 /* ogg */ or 0x52494646 /* RIFF */
            or 0x44445320 /* DDS */ or 0xCECAEFBE /* .resources */ or 0x47494638 /* GIF */
            || (d[0] == 0xFF && d[1] == 0xD8) /* JPEG */ || (d[0] == 0x1F && d[1] == 0x8B) /* gzip */
            || (d[0] == 0x78 && d[1] is 0x01 or 0x5E or 0x9C or 0xDA) /* zlib */;
    }
}

static class Names
{
    public static string Join(string ns, string name) => string.IsNullOrEmpty(ns) ? name : ns + "." + name;

    public static string TypeDef(MetadataReader md, TypeDefinitionHandle h)
    {
        var td = md.GetTypeDefinition(h);
        var decl = td.GetDeclaringType();
        var name = md.GetString(td.Name);
        return decl.IsNil ? Join(md.GetString(td.Namespace), name) : TypeDef(md, decl) + "/" + name;
    }

    public static string TypeRef(MetadataReader md, TypeReferenceHandle h)
    {
        var tr = md.GetTypeReference(h);
        var name = md.GetString(tr.Name);
        return tr.ResolutionScope.Kind == HandleKind.TypeReference
            ? TypeRef(md, (TypeReferenceHandle)tr.ResolutionScope) + "/" + name
            : Join(md.GetString(tr.Namespace), name);
    }

    public static string Method(MetadataReader md, MethodDefinitionHandle h)
    {
        var m = md.GetMethodDefinition(h);
        return TypeDef(md, m.GetDeclaringType()) + "::" + md.GetString(m.Name);
    }
}

sealed class Sig : ISignatureTypeProvider<string, object>
{
    public string GetPrimitiveType(PrimitiveTypeCode c) => "System." + c;
    public string GetTypeFromDefinition(MetadataReader r, TypeDefinitionHandle h, byte k) => Names.TypeDef(r, h);
    public string GetTypeFromReference(MetadataReader r, TypeReferenceHandle h, byte k) => Names.TypeRef(r, h);
    public string GetTypeFromSpecification(MetadataReader r, object ctx, TypeSpecificationHandle h, byte k) => r.GetTypeSpecification(h).DecodeSignature(this, ctx);
    public string GetSZArrayType(string e) => e + "[]";
    public string GetArrayType(string e, ArrayShape s) => e + "[" + new string(',', Math.Max(0, s.Rank - 1)) + "]";
    public string GetByReferenceType(string e) => e + "&";
    public string GetPointerType(string e) => e + "*";
    public string GetPinnedType(string e) => e;
    public string GetModifiedType(string modifier, string unmodified, bool required) => unmodified;
    public string GetGenericInstantiation(string g, ImmutableArray<string> a) => g + "<" + string.Join(",", a) + ">";
    public string GetGenericMethodParameter(object ctx, int i) => "!!" + i;
    public string GetGenericTypeParameter(object ctx, int i) => "!" + i;
    public string GetFunctionPointerType(MethodSignature<string> s) => "fnptr";
}

static class Report
{
    static readonly string[] TierOrder = { "alert", "review", "note" };

    public static string Build(List<string> roots, List<ModInfo> mods, List<Finding> all, Scanner s, TimeSpan took)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# mod-scan report").AppendLine();
        foreach (var r in roots) sb.AppendLine($"- root: `{r}`");
        sb.AppendLine($"- {mods.Count} mods, {s.Files:N0} files, {s.Assemblies} assemblies ({s.DistinctAssemblies} distinct scanned, {s.KnownCopies} copies of known libraries), {s.UndecodableMethods} method bodies that did not decode, {took.TotalSeconds:F1} s");
        var flagged = all.Where(f => f.Tier != "note").Select(f => f.Mod).Distinct().Count();
        var alerted = all.Where(f => f.Tier == "alert").Select(f => f.Mod).Distinct().Count();
        sb.AppendLine($"- mods with an alert: {alerted}; with alert or review: {flagged}; note only or clean: {mods.Count - flagged}").AppendLine();

        sb.AppendLine("| class | tier | mods | mods, in an Assemblies folder | assemblies or files |").AppendLine("|---|---|---|---|---|");
        var classes = all.GroupBy(f => (f.Tier, f.Class))
            .OrderBy(g => Array.IndexOf(TierOrder, g.Key.Tier)).ThenByDescending(g => g.Select(f => f.Mod).Distinct().Count());
        foreach (var g in classes)
            sb.AppendLine($"| {g.Key.Class} | {g.Key.Tier} | {g.Select(f => f.Mod).Distinct().Count()} | {g.Where(f => f.InAssemblies).Select(f => f.Mod).Distinct().Count()} | {g.Select(f => f.Assembly ?? f.File).Distinct().Count()} |");

        foreach (var tier in new[] { "alert", "review" })
        {
            sb.AppendLine().AppendLine($"## {tier}");
            foreach (var cg in all.Where(f => f.Tier == tier).GroupBy(f => f.Class).OrderBy(g => g.Key))
            {
                sb.AppendLine().AppendLine($"### {cg.Key}");
                foreach (var ag in cg.GroupBy(f => f.Assembly ?? "(file)").OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
                {
                    if (ag.Key == "(file)")
                    {
                        foreach (var f in ag) sb.AppendLine($"- {f.Mod}: `{f.File}`: {f.What}{(f.Context == null ? "" : $" ({f.Context})")}");
                        continue;
                    }
                    var modsHolding = ag.Select(f => f.Mod).Distinct().ToList();
                    var files = ag.Select(f => f.File).Distinct().ToList();
                    sb.AppendLine($"- **{ag.Key}** in {modsHolding.Count} mod(s): {string.Join("; ", modsHolding.Take(6))}{(modsHolding.Count > 6 ? $"; +{modsHolding.Count - 6} more" : "")} (`{files[0]}`{(files.Count > 1 ? $" +{files.Count - 1}" : "")})");
                    var lines = ag.Select(f => $"{f.What} @ {f.Where ?? "-"}{(f.Context == null ? "" : $" | {f.Context}")}").Distinct().ToList();
                    foreach (var l in lines.Take(8)) sb.AppendLine($"  - {l}");
                    if (lines.Count > 8) sb.AppendLine($"  - … {lines.Count - 8} more");
                }
            }
        }

        sb.AppendLine().AppendLine("## note");
        foreach (var cg in all.Where(f => f.Tier == "note").GroupBy(f => f.Class).OrderBy(g => g.Key))
        {
            var top = cg.GroupBy(f => f.What).Select(g => (what: g.Key, mods: g.Select(f => f.Mod).Distinct().Count()))
                .OrderByDescending(x => x.mods).ThenBy(x => x.what).ToList();
            sb.AppendLine().AppendLine($"### {cg.Key} ({cg.Select(f => f.Mod).Distinct().Count()} mods)");
            foreach (var (what, n) in top.Take(25)) sb.AppendLine($"- {what}: {n} mod(s)");
            if (top.Count > 25) sb.AppendLine($"- … {top.Count - 25} more");
        }
        return sb.ToString();
    }
}
