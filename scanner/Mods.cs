using System.Xml;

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
