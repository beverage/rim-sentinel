using System.Collections.Immutable;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

sealed class Scanner
{
    public int Files, Assemblies, DistinctAssemblies, UndecodableMethods, KnownCopies;
    public long ClassSteps;  // spent by every assembly's search for identity-send and log-send, against AssemblyScan.MaxSteps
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
        return new Finding(Classes.BundledInterpreter, $"{Languages[g - 1]} interpreter", null, kind);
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
            if (AdminManifest(bytes) is { } level)
                yield return new Finding(Classes.Elevation, $"admin manifest: {level}", null, managed ? "managed (.NET)" : "native");
            if (BackupExt.IsMatch(path))
                yield return new Finding(Classes.BackupBinary, $"Windows executable named {ext}", null, managed ? "managed (.NET)" : "native");
            else if (DataExt.Contains(ext))
                yield return new Finding(Classes.DisguisedBinary, $"Windows executable named {ext}", null, managed ? "managed (.NET)" : "native");
            else if (!CodeExt.Contains(ext))
                yield return new Finding(Classes.NativeBinary, $"Windows executable named {ext}", null, managed ? "managed (.NET)" : "native");
            if (managed)
                foreach (var f in ScanAssembly(bytes)) yield return f;
            else if (CodeExt.Contains(ext))
                yield return new Finding(Classes.NativeBinary, "native Windows binary", null, null);
            yield break;
        }
        if (elf || macho)
        {
            var kind = elf ? "ELF (Linux)" : "Mach-O (macOS)";
            if (BundledInterpreter(path, kind) is { } interp) yield return interp;
            yield return DataExt.Contains(ext)
                ? new Finding(Classes.DisguisedBinary, $"{kind} binary named {ext}", null, null)
                : new Finding(Classes.NativeBinary, NativeExt.Contains(ext) ? $"{kind} binary" : $"{kind} binary named {ext}", null, null);
            yield break;
        }
        if (ext == ".manifest")
            foreach (var f in ScanText(path, "in a manifest", Text.Manifest)) yield return f;
        if (ScriptExt.Contains(ext) || shebang)
            yield return new Finding(Classes.ScriptFile, shebang && !ScriptExt.Contains(ext) ? $"script (#!) named {ext}" : $"{ext} file", null, null);
        else if (ArchiveExt.Contains(ext))
            yield return new Finding(Classes.Archive, $"{ext} archive", null, null);
        // A script's text, and the bytes of Python code (a .pyc, or a module rim-sentinel laid out
        // from a PyInstaller app), where string constants sit as plain text.
        if (ScriptExt.Contains(ext) || shebang || ext == ".pyc")
            foreach (var f in ScanText(path, ext == ".pyc" ? "in Python code" : "in a script",
                ext is ".pyc" or ".py" ? Text.Python : Text.Script)) yield return f;
    }

    const int TextCap = 8 << 20;  // bytes of one script or code file read for strings

    // What a text file is read for. Every kind for mining strings; a script also for elevation and
    // persistence, and a manifest for the run level it asks for. Python code is not read for
    // those: a bundled runtime's own modules, pip and the standard library's tests, name sudo and
    // icacls in help text and in tests.
    enum Text { Script, Python, Manifest }

    static IEnumerable<Finding> ScanText(string path, string where, Text kind)
    {
        byte[] bytes;
        try
        {
            using var fs = File.OpenRead(path);
            bytes = new byte[(int)Math.Min(fs.Length, TextCap)];
            fs.ReadExactly(bytes);
        }
        catch (Exception) { yield break; }
        var text = Decode(bytes);
        foreach (var hit in Rules.MiningIn(text))
            yield return new Finding(Classes.Mining, hit, null, where);
        if (kind == Text.Script)
            foreach (var (c, what) in Rules.ReachIn(text)) yield return new Finding(c, what, null, where);
        if (kind == Text.Manifest && Rules.AdminManifestIn(text) is { } level)
            yield return new Finding(Classes.Elevation, $"admin manifest: {level}", null, where);
    }

    // A manifest's run level in a binary's bytes: each place a level's name occurs is decoded with
    // what comes before it, so a large binary is not decoded whole.
    static string AdminManifest(byte[] bytes)
    {
        foreach (var word in Rules.ManifestLevels)
            for (int from = 0; from < bytes.Length;)
            {
                int i = bytes.AsSpan(from).IndexOf(word);
                if (i < 0) break;
                i += from;
                int start = Math.Max(0, i - 64), end = Math.Min(bytes.Length, i + word.Length + 1);
                if (Rules.AdminManifestIn(Encoding.Latin1.GetString(bytes, start, end - start)) is { } level) return level;
                from = i + 1;
            }
        return null;
    }

    // UTF-16 by its byte order mark, or by zero bytes in every other place (PowerShell's editor
    // saves UTF-16 without one); anything else as Latin-1, which keeps ASCII as it is in UTF-8.
    static string Decode(byte[] b)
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
            return new[] { new Finding(Classes.KnownLibrary, lib, null, null) { Assembly = lib } };
        }
        if (!cache.TryGetValue(sha, out var list))
        {
            DistinctAssemblies++;
            try { list = AssemblyScan.Run(bytes, sha, this); }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                list = new List<Finding> { new(Classes.Unreadable, "metadata does not decode", null, AssemblyScan.Describe(e)) { Assembly = sha[..12] } };
            }
            cache[sha] = list;
        }
        return list;
    }

    public void CountUndecodable() => UndecodableMethods++;
}
