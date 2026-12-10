record Finding(string Tier, string Class, string What, string Where, string Context)
{
    public string Mod { get; init; }
    public string File { get; init; }
    public string Assembly { get; init; }
    public bool InAssemblies { get; init; }  // under a folder named Assemblies: what the game itself loads
}
