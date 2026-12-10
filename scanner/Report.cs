using System.Text;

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
