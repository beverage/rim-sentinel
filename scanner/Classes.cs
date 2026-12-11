// A finding's class and the tier it is reported at. A tier outside the three stops the scanner on
// first use, where a misspelt one would drop the class from every profile without a word.
sealed record FindingClass(string Name, string Tier)
{
    public string Tier { get; } = Tier is "alert" or "review" or "note"
        ? Tier : throw new ArgumentException($"class {Name}: tier {Tier} is not alert, review or note");
}

// Every class this scanner reports, with its tier. Changing a tier here also takes the Python
// side: a new rule set in profile.RULES, an entry in profile.SINCE for a class that newly reaches
// review (or every profile made before would gain its keys at once), and the canary's
// expectations in cli.py (CANARY_ALERTS, CANARY_MIN_CLASSES). The pipeline's archive reader
// writes `archive` findings of its own, at review and alert, for archive entries it cannot read;
// the scanner's own `archive` findings are notes.
static class Classes
{
    // alert: raised when a version gains one, an item's first version included.
    public static readonly FindingClass BundledInterpreter = new("bundled-interpreter", "alert");
    public static readonly FindingClass DisguisedBinary = new("disguised-binary", "alert");
    public static readonly FindingClass Elevation = new("elevation", "alert");  // administrator or SYSTEM rights, file permissions
    public static readonly FindingClass ExfilEndpoint = new("exfil-endpoint", "alert");
    public static readonly FindingClass Mining = new("mining", "alert");
    public static readonly FindingClass Persistence = new("persistence", "alert");  // runs at boot, login or on a schedule, or in another program's start
    public static readonly FindingClass Process = new("process", "alert");
    public static readonly FindingClass ScriptHost = new("script-host", "alert");
    public static readonly FindingClass SecretPath = new("secret-path", "alert");
    public static readonly FindingClass Secrets = new("secrets", "alert");
    public static readonly FindingClass Unreadable = new("unreadable", "alert");  // metadata or a file the scan could not read to the end

    // review: raised as a gain when a version gains one; on an item's first version, only when the
    // item was published at most 7 days before it.
    public static readonly FindingClass ApiByName = new("api-by-name", "review");
    public static readonly FindingClass ClipboardRead = new("clipboard-read", "review");
    public static readonly FindingClass Compile = new("compile", "review");
    public static readonly FindingClass Decrypt = new("decrypt", "review");
    public static readonly FindingClass EmbeddedAssembly = new("embedded-assembly", "review");
    public static readonly FindingClass FileUpload = new("file-upload", "review");
    public static readonly FindingClass IdentitySend = new("identity-send", "review");  // an identity read and a send in one class
    public static readonly FindingClass HighEntropyResource = new("high-entropy-resource", "review");
    public static readonly FindingClass LogSend = new("log-send", "review");  // the game log or saves read and a send in one class
    public static readonly FindingClass LoadBytes = new("load-bytes", "review");
    public static readonly FindingClass LoadFile = new("load-file", "review");
    public static readonly FindingClass LongBase64 = new("long-base64", "review");
    public static readonly FindingClass Native = new("native", "review");
    public static readonly FindingClass NativeBinary = new("native-binary", "review");
    public static readonly FindingClass Network = new("network", "review");
    public static readonly FindingClass NetworkUpload = new("network-upload", "review");
    public static readonly FindingClass Obfuscation = new("obfuscation", "review");
    public static readonly FindingClass RawIp = new("raw-ip", "review");
    public static readonly FindingClass Registry = new("registry", "review");
    public static readonly FindingClass ScriptFile = new("script-file", "review");
    public static readonly FindingClass ShellString = new("shell-string", "review");
    public static readonly FindingClass SuspiciousHost = new("suspicious-host", "review");

    // note: reported, and raised through two kinds only. A URL host a version gains raises
    // new-host, and the namespaces an assembly defines match a new item against the items it may
    // repost.
    public static readonly FindingClass Archive = new("archive", "note");
    public static readonly FindingClass BackupBinary = new("backup-binary", "note");
    public static readonly FindingClass Emit = new("emit", "note");
    public static readonly FindingClass EnvPaths = new("env-paths", "note");
    public static readonly FindingClass FileDelete = new("file-delete", "note");
    public static readonly FindingClass Identity = new("identity", "note");
    public static readonly FindingClass Interop = new("interop", "note");
    public static readonly FindingClass KnownLibrary = new("known-library", "note");
    public static readonly FindingClass Namespace = new("namespace", "note");
    public static readonly FindingClass OpenUrl = new("open-url", "note");
    public static readonly FindingClass ProcessInfo = new("process-info", "note");
    public static readonly FindingClass Steam = new("steam", "note");
    public static readonly FindingClass Url = new("url", "note");
}
