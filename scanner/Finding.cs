record Finding(string Tier, string Class, string What, string Where, string Context)
{
    public Finding(FindingClass c, string what, string where, string context) : this(c.Tier, c.Name, what, where, context) { }

    public string Mod { get; init; }
    public string File { get; init; }
    public string Assembly { get; init; }
    public bool InAssemblies { get; init; }  // under a folder named Assemblies: what the game itself loads
}
