using System.Globalization;
using System.Text.RegularExpressions;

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

    // Reaching past the player's own rights or past the game's own run: asking for administrator
    // rights, acting as the SYSTEM account, changing who may open a file (`elevation`); a program
    // set to run at boot, at login or on a schedule, a service, or code put into another
    // program's start (`persistence`). A mod has no reason for any of these, and a process alert
    // alone cannot tell them from opening a folder. Findings name the kind first ("scheduled
    // task: schtasks"), and a version's key is the kind. A tool that guards against these names
    // them too, to look for them, and is reported the same way.
    static readonly (Regex pattern, FindingClass c, string kind)[] ReachStrings =
    {
        // ProcessStartInfo.Verb's value, alone in its string; or PowerShell's switch.
        (new(@"^\s*runas\s*$|-Verb\s+RunAs\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), Classes.Elevation, "runas"),
        (new(@"\brequireAdministrator\b|\bhighestAvailable\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), Classes.Elevation, "admin run level"),
        (new(@"\bS-1-5-18\b|NT AUTHORITY\\SYSTEM\b|\bLocalSystem\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), Classes.Elevation, "SYSTEM account"),
        (new(@"\bicacls\b|\btakeown\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), Classes.Elevation, "permissions"),
        // AppleScript's own form, not the phrase, which help text uses too.
        (new(@"do shell script\b.*\bwith administrator privileges|\bsudo\s+-?\w|\bpkexec\b|AuthorizationExecuteWithPrivileges", RegexOptions.IgnoreCase | RegexOptions.Compiled), Classes.Elevation, "admin prompt"),
        (new(@"schtasks|\bSchedule\.Service\b|0F87369F-A4E5-4CFC-BD3E-73E6154572DD|<(?:Boot|Logon)Trigger\b|schemas\.microsoft\.com/windows/2004/02/mit/task|Register-ScheduledTask|\bcrontab\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled), Classes.Persistence, "scheduled task"),
        (new(@"CurrentVersion\\(?:Run|RunOnce|RunServices|RunServicesOnce|Policies\\Explorer\\Run)\b|Start Menu\\Programs\\Startup\b|\\Winlogon\b|Image File Execution Options|AppInit_DLLs|LaunchAgents|LaunchDaemons|\.config/autostart\b|\bsystemctl\s+(?:--user\s+)?enable\b|\bSMAppService\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled), Classes.Persistence, "autostart"),
        (new(@"\bsc(?:\.exe)?\s+(?:create|config)\b|\bNew-Service\b|CurrentControlSet\\Services\\", RegexOptions.IgnoreCase | RegexOptions.Compiled), Classes.Persistence, "service"),
        (new(@"STARTUP_HOOKS|\bCOR(?:ECLR)?_ENABLE_PROFILING\b|\bDOTNET_ADDITIONAL_DEPS\b|\bdoorstop_config\.ini\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), Classes.Persistence, "startup hook"),
    };

    public static IEnumerable<(FindingClass c, string what)> ReachIn(string s)
    {
        foreach (var (pattern, c, kind) in ReachStrings)
            if (pattern.Match(s) is { Success: true } m) yield return (c, $"{kind}: {m.Value.Trim()}");
        // A native entry point named alone in a string, for GetProcAddress or NativeLibrary.GetExport.
        if (s.Length <= 64 && ReachNative(s.Trim()) is ({ } nc, { } nk)) yield return (nc, $"{nk}: {s.Trim()}");
    }

    // The same reach by call, as (class, kind).
    public static (FindingClass c, string kind)? ReachCall(string type, string member)
    {
        var t = StripGeneric(type);
        if (member == "SetAccessControl" && t is "System.IO.File" or "System.IO.Directory" or "System.IO.FileInfo"
                or "System.IO.DirectoryInfo" or "System.IO.FileSystemAclExtensions" or "Microsoft.Win32.RegistryKey")
            return (Classes.Elevation, "permissions");
        if (t.StartsWith("Microsoft.Win32.TaskScheduler.")) return (Classes.Persistence, "scheduled task");
        if (t is "System.ServiceProcess.ServiceInstaller" or "System.Configuration.Install.ManagedInstallerClass")
            return (Classes.Persistence, "service");
        return null;
    }

    // And by native entry point, declared for P/Invoke or named in a string.
    static readonly Regex NativeToken = new(
        @"^(AdjustTokenPrivileges|CreateProcessAsUser\w*|CreateProcessWith(?:Token|Logon)W|ImpersonateLoggedOnUser|DuplicateTokenEx?|LogonUser[AW]?|SetTokenInformation)$",
        RegexOptions.Compiled);
    static readonly Regex NativePermissions = new(
        @"^(SetNamedSecurityInfo[AW]?|SetSecurityInfo|SetFileSecurity[AW]?|SetKernelObjectSecurity)$", RegexOptions.Compiled);
    static readonly Regex NativeService = new(@"^(CreateService[AW]?|ChangeServiceConfig2?[AW]?)$", RegexOptions.Compiled);
    public static (FindingClass c, string kind)? ReachNative(string entry) =>
        entry == "AuthorizationExecuteWithPrivileges" ? (Classes.Elevation, "admin prompt")
        : NativeToken.IsMatch(entry) ? (Classes.Elevation, "token")
        : NativePermissions.IsMatch(entry) ? (Classes.Elevation, "permissions")
        : NativeService.IsMatch(entry) ? (Classes.Persistence, "service")
        : null;

    // Environment.GetFolderPath given the startup folder by its enum value, which leaves no path
    // string: Startup is 7, CommonStartup 24.
    public static (FindingClass c, string kind)? ReachFolder(string type, string member, int? folder) =>
        StripGeneric(type) == "System.Environment" && member == "GetFolderPath" && folder is 7 or 24
            ? (Classes.Persistence, "autostart") : null;

    // A Windows application manifest asking to run as administrator, in a PE's resources or beside it.
    static readonly Regex AdminManifest = new(@"level\s*=\s*[""'](requireAdministrator|highestAvailable)[""']",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    public static string AdminManifestIn(string text) => AdminManifest.Match(text) is { Success: true } m ? m.Groups[1].Value : null;
    // The run levels as they sit in a manifest's bytes, to find one without decoding a whole binary.
    public static readonly byte[][] ManifestLevels = { "requireAdministrator"u8.ToArray(), "highestAvailable"u8.ToArray() };

    public static IEnumerable<FindingClass> Call(string type, string member, string first)
    {
        var t = StripGeneric(type);
        var last = t[(t.LastIndexOfAny(new[] { '.', '/' }) + 1)..];

        if (NetTypes.Contains(t) || NetPrefixes.Any(t.StartsWith)) yield return Classes.Network;
        else if (t.StartsWith("Steamworks."))
        {
            if (last.StartsWith("SteamNetworking") || member is "GetAuthSessionTicket" or "GetAuthTicketForWebApi")
                yield return Classes.Network;
            else yield return Classes.Steam;
        }
        else if (!t.StartsWith("RimWorld.") && !t.StartsWith("Verse.") && NetName.IsMatch(last)) yield return Classes.Network;
        if (Sends(type, member)) yield return Classes.NetworkUpload;

        // Starting, killing or listing processes: an alert on its own, since a mod has little
        // reason to and every other check can be routed around through a process it starts.
        if (t == "System.Diagnostics.Process")
            yield return member is "Start" or "Kill" or "GetProcesses" or "GetProcessesByName" or "GetProcessById" or "set_StartInfo"
                ? Classes.Process : Classes.ProcessInfo;
        if (t == "System.Diagnostics.ProcessStartInfo") yield return Classes.Process;
        if (t == "Microsoft.VisualBasic.Interaction" && member == "Shell") yield return Classes.Process;

        if (t == "System.Runtime.InteropServices.Marshal")
            yield return member == "GetDelegateForFunctionPointer" ? Classes.Native : Classes.Interop;
        if (t == "System.Runtime.InteropServices.NativeLibrary") yield return Classes.Native;

        if ((t == "System.Reflection.Assembly" || t == "System.AppDomain") && member == "Load" && first == "System.Byte[]")
            yield return Classes.LoadBytes;
        if (t == "System.Reflection.Assembly" && member is "LoadFrom" or "LoadFile" or "UnsafeLoadFrom")
            yield return Classes.LoadFile;
        if (t == "System.Runtime.Loader.AssemblyLoadContext")
        {
            if (member == "LoadFromStream") yield return Classes.LoadBytes;
            else if (member.StartsWith("LoadFrom") || member.StartsWith("LoadUnmanagedDll")) yield return Classes.LoadFile;
        }
        if (t.StartsWith("System.Reflection.Emit.")) yield return Classes.Emit;
        if ((t == "System.Linq.Expressions.LambdaExpression" || t == "System.Linq.Expressions.Expression`1") && member == "Compile")
            yield return Classes.Emit;
        if (t is "System.CodeDom.Compiler.CodeDomProvider" or "System.CodeDom.Compiler.CompilerParameters" or "Microsoft.CSharp.CSharpCodeProvider"
            || t.StartsWith("Microsoft.CodeAnalysis."))
            yield return Classes.Compile;

        if (t == "System.Security.Cryptography.ProtectedData") yield return Classes.Secrets;
        if (t.StartsWith("Microsoft.Win32.Registry")) yield return Classes.Registry;
        if (t == "UnityEngine.GUIUtility" && member == "get_systemCopyBuffer") yield return Classes.ClipboardRead;
        if (t == "System.Windows.Forms.Clipboard" && member.StartsWith("Get")) yield return Classes.ClipboardRead;
        if (t.StartsWith("System.Security.Cryptography.") && member == "CreateDecryptor") yield return Classes.Decrypt;

        if (t == "System.Environment" && member is "get_UserName" or "get_MachineName" or "get_UserDomainName") yield return Classes.Identity;
        if (t == "UnityEngine.SystemInfo" && member is "get_deviceUniqueIdentifier" or "get_deviceName") yield return Classes.Identity;
        if (t == "System.Environment" && member is "GetFolderPath" or "GetEnvironmentVariable" or "GetEnvironmentVariables" or "ExpandEnvironmentVariables")
            yield return Classes.EnvPaths;
        if ((t == "System.IO.File" || t == "System.IO.Directory") && member == "Delete") yield return Classes.FileDelete;
        if (t == "UnityEngine.Application" && member == "OpenURL") yield return Classes.OpenUrl;
    }

    // Who the player is, as a call can read it: a find on its own is a note (`identity`); read
    // in the same class as a send it is the shape of data collection (`identity-send`).
    public static string IdentityKind(string type, string member)
    {
        var t = StripGeneric(type);
        return (t, member) switch
        {
            ("System.Environment", "get_UserName" or "get_UserDomainName") => "user name",
            ("System.Security.Principal.WindowsIdentity", "GetCurrent") => "user name",
            ("System.Environment", "get_MachineName") => "machine name",
            ("UnityEngine.SystemInfo", "get_deviceName") => "machine name",
            ("UnityEngine.SystemInfo", "get_deviceUniqueIdentifier") => "device ID",
            ("System.Net.NetworkInformation.NetworkInterface", "GetPhysicalAddress") => "MAC address",
            ("Steamworks.SteamUser", "GetSteamID") => "Steam ID",
            ("Steamworks.SteamFriends", "GetPersonaName") => "Steam name",
            // A ticket lets the server it is sent to look up the player's Steam ID.
            ("Steamworks.SteamUser", "GetAuthSessionTicket" or "GetAuthTicketForWebApi") => "Steam ticket",
            ("Verse.SteamUtility", "get_SteamPersonaName") => "Steam name",
            _ => null,
        };
    }

    // The player's game log and saves, by call or by a string naming them; read in the same
    // class as a send they make `log-send`.
    public static string PersonalFileKind(string type, string member)
    {
        var t = StripGeneric(type);
        return (t, member) switch
        {
            ("UnityEngine.Application", "get_consoleLogPath") => "game log",
            ("Verse.GenFilePaths", "get_SavedGamesFolderPath" or "FilePathForSavedGame" or "get_AllSavedGameFiles") => "saves",
            _ => null,
        };
    }
    static readonly Regex LogName = new(@"\bPlayer(?:-prev)?\.log\b|\boutput_log\.txt\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex SaveName = new(@"\.rws\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    public static string PersonalFileString(string s) =>
        LogName.IsMatch(s) ? "game log" : SaveName.IsMatch(s) ? "saves" : null;

    public static IEnumerable<string> HostsIn(string s) =>
        Url.Matches(s).Select(m => m.Groups[1].Value.ToLowerInvariant());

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

    public static IEnumerable<(FindingClass c, string what)> String(string s)
    {
        if (Exfil.IsMatch(s)) yield return (Classes.ExfilEndpoint, Exfil.Match(s).Value);
        if (SecretPath.IsMatch(s)) yield return (Classes.SecretPath, SecretPath.Match(s).Value);
        if (Mining.Match(s) is { Success: true } mm) yield return (Classes.Mining, mm.Value.ToLowerInvariant());
        if (ShellMatch(s) is { Success: true } sm) yield return (Classes.ShellString, sm.Value);
        foreach (var hit in ReachIn(s)) yield return hit;
        foreach (var (pattern, engine) in HostNames)
            if (pattern.Match(s) is { Success: true } hm) yield return (Classes.ScriptHost, $"{engine}: {hm.Value}");
        if (OddHost.IsMatch(s)) yield return (Classes.SuspiciousHost, OddHost.Match(s).Value);
        if (ApiByName.IsMatch(s)) yield return (Classes.ApiByName, s);
        foreach (Match m in Ip.Matches(s))
        {
            var o = Enumerable.Range(1, 4).Select(i => int.Parse(m.Groups[i].Value)).ToArray();
            if (o.Any(x => x > 255) || o.All(x => x < 10) || (o[0] < 10 && o[3] == 0)) continue;  // versions, not addresses
            if (o[0] is 0 or 127 or 10 or 255 || (o[0] == 192 && o[1] == 168) || (o[0] == 172 && o[1] is >= 16 and <= 31)) continue;
            yield return (Classes.RawIp, m.Value);
        }
        foreach (var host in Url.Matches(s).Select(m => m.Groups[1].Value.ToLowerInvariant()).Distinct())
            yield return (Classes.Url, host);
        if (s.Length >= 300 && Base64.IsMatch(s) && s.Any(char.IsDigit) && s.Any(char.IsLower) && s.Any(char.IsUpper))
            yield return (Classes.LongBase64, $"{s.Length} chars");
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
