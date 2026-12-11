using System.Collections.Immutable;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;

// One assembly's findings, read from its metadata and method bodies in five passes: method
// bodies, references no body reached, the string heap, embedded resources, and the names it
// defines. Nothing in it is loaded or run. Metadata that cannot be read to the end is an alert
// (`unreadable`): a mod can craft it to stop a scanner before the part that matters. Running out
// of memory is this machine's fault, not the assembly's, so it stops the scan to be tried again.
sealed class AssemblyScan
{
    static readonly Dictionary<ushort, OperandType> Ops = typeof(OpCodes)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Select(f => (OpCode)f.GetValue(null))
        .ToDictionary(o => (ushort)o.Value, o => o.OperandType);

    readonly PEReader pe;
    readonly MetadataReader md;
    readonly Sig sig = new();
    readonly Scanner scanner;
    readonly string label;
    readonly List<Finding> found = new();
    readonly HashSet<string> seen = new();
    // Left by the method-body pass for the passes after it.
    readonly Dictionary<string, string> firstUse = new();  // string literal -> first method loading it
    readonly HashSet<EntityHandle> calledRefs = new();
    // What each outermost class reads about the player and whether it sends, keyed by the class's
    // full name. Nested classes count as their outermost one, since the compiler moves lambdas
    // and async methods into nested classes of their own.
    readonly Dictionary<string, ClassUse> uses = new();
    int undecodable;

    sealed class ClassUse(string name)
    {
        public readonly string Name = name;
        public readonly SortedDictionary<string, string> Identity = new(), Files = new();  // kind -> first call or string
        public readonly SortedSet<string> Hosts = new();
        public readonly HashSet<string> Calls = new();  // other outermost classes of this assembly it calls
        public string Send;
    }
    // Two calls deep finds a payload built by a helper class and posted by another; one more
    // finds nothing new in the mods the rule was tried on (2026-12-11).
    const int Hops = 2;
    const long MaxSteps = 50_000_000;
    readonly Dictionary<MethodDefinitionHandle, string> outerOf = new();

    AssemblyScan(PEReader pe, string sha, Scanner scanner)
    {
        this.pe = pe;
        this.scanner = scanner;
        md = pe.GetMetadataReader();
        label = md.IsAssembly
            ? $"{md.GetString(md.GetAssemblyDefinition().Name)} {md.GetAssemblyDefinition().Version} ({sha[..8]})"
            : $"{md.GetString(md.GetModuleDefinition().Name)} (module, {sha[..8]})";
    }

    public static List<Finding> Run(byte[] bytes, string sha, Scanner scanner)
    {
        using var pe = new PEReader(ImmutableArray.Create(bytes));
        var scan = new AssemblyScan(pe, sha, scanner);
        scan.Pass("method", scan.MethodBodies);
        scan.Pass("reference", scan.UncalledReferences);
        scan.Pass("string heap", scan.StringHeap);
        scan.Pass("resource", scan.Resources);
        scan.Pass("type and name", scan.TypesAndNames);
        return scan.found;
    }

    // A pass that stops partway keeps what it found, and the passes after it still run.
    void Pass(string name, Action pass)
    {
        try { pass(); }
        catch (Exception e) when (e is not OutOfMemoryException) { Add(Classes.Unreadable, $"{name} pass stopped partway", null, Describe(e)); }
    }

    // Each item read on its own: one whose metadata stops the read is counted, and the items after
    // it are still read, so a bad item cannot hide the ones behind it.
    void Each<T>(string items, IEnumerable<T> all, Action<T> read)
    {
        int n = 0, failed = 0;
        string first = null;
        foreach (var item in all)
        {
            n++;
            try { read(item); }
            catch (Exception e) when (e is not OutOfMemoryException) { if (failed++ == 0) first = $"#{n}, {Describe(e)}"; }
        }
        if (failed > 0) Add(Classes.Unreadable, $"{items} whose metadata does not decode", null, $"{failed} of {n}; first: {first}");
    }

    // A finding, unless one with the same class, text and place is already in; the first one stays.
    void Add(FindingClass c, string what, string where, string context)
    {
        if (seen.Add($"{c.Name}|{what}|{where}"))
            found.Add(new Finding(c, what, where, context) { Assembly = label });
    }

    // 1. Every method body: what it calls and which string literals it loads.
    void MethodBodies()
    {
        Each("methods", md.MethodDefinitions, Method);
        ClassSends();
        if (undecodable > 0) Add(Classes.Obfuscation, $"IL that does not decode in {undecodable} methods", null, null);
    }

    void Method(MethodDefinitionHandle mh)
    {
        var m = md.GetMethodDefinition(mh);
        string where;
        try { where = Names.Method(md, mh); }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            // The body is still read, under the method's row number.
            where = $"(method #{MetadataTokens.GetRowNumber(mh)})";
            Add(Classes.Unreadable, "methods whose full names do not decode", null, $"first: {where}, {Describe(e)}");
        }

        // An ImplMap row is read for any method, and the runtime ignores it on one that is not
        // P/Invoke, so one that does not decode does not stop the body being read.
        try
        {
            var imp = m.GetImport();
            if (!imp.Module.IsNil)
            {
                var module = md.GetString(md.GetModuleReference(imp.Module).Name);
                var entry = imp.Name.IsNil ? md.GetString(m.Name) : md.GetString(imp.Name);
                Add(Classes.Native, $"P/Invoke {module}!{entry}", where, null);
                if (Rules.NativeProcess.IsMatch(entry)) Add(Classes.Process, $"P/Invoke {module}!{entry}", where, null);
                if (Rules.ReachNative(entry) is ({ } rc, { } rk)) Add(rc, $"{rk}: P/Invoke {module}!{entry}", where, null);
            }
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            Add(Classes.Unreadable, "P/Invoke entries whose metadata does not decode", null, $"first: {where}, {Describe(e)}");
        }
        if (m.RelativeVirtualAddress == 0) return;

        var (calls, strings, targets) = ReadBody(m);
        foreach (var s in strings) firstUse.TryAdd(s, where);
        Calls(where, calls, strings, targets);
    }

    // A class that reads who the player is, or their game log or saves, and also sends data out.
    // A static read cannot follow the value to the send, so this is a sign to read the class,
    // not proof that it sends what it read.
    // The read and the send count together when one class reaches both through the assembly's
    // own calls, at most Hops calls deep, so a payload built in one class and posted by another
    // is found: that is, when the classes that reach the sender and those that reach the reader
    // meet. Each kind is reported once per sending class. The search is bounded by MaxSteps over
    // the whole scan, all assemblies together; an assembly that finds the steps spent is reported
    // as unreadable rather than left to stall the scan. The most any mod tried needed was 5,434.
    void ClassSends()
    {
        var senders = uses.Where(kv => kv.Value.Send != null).Select(kv => kv.Key).OrderBy(k => k, StringComparer.Ordinal).ToList();
        var readers = uses.Where(kv => kv.Value.Identity.Count + kv.Value.Files.Count > 0).Select(kv => kv.Key)
            .OrderBy(k => k, StringComparer.Ordinal).ToList();
        if (senders.Count == 0 || readers.Count == 0) return;

        var callers = new Dictionary<string, List<string>>();
        foreach (var (c, u) in uses)
            foreach (var callee in u.Calls)
                (callers.TryGetValue(callee, out var l) ? l : callers[callee] = new List<string>()).Add(c);
        var ancestors = new Dictionary<string, HashSet<string>>();
        HashSet<string> Reaching(string x)  // the classes that reach x within Hops calls, x included
        {
            if (ancestors.TryGetValue(x, out var a)) return a;
            a = new HashSet<string> { x };
            var edge = new List<string> { x };
            for (int hop = 0; hop < Hops && edge.Count > 0 && scanner.ClassSteps <= MaxSteps; hop++)
            {
                var next = new List<string>();
                foreach (var c in edge)
                    if (callers.TryGetValue(c, out var cs))
                        foreach (var caller in cs) { scanner.ClassSteps++; if (a.Add(caller)) next.Add(caller); }
                edge = next;
            }
            return ancestors[x] = a;
        }

        var reported = new HashSet<(FindingClass, string, string)>();  // class, kind, sending class
        foreach (var s in senders)
        {
            var su = uses[s];
            var mine = Reaching(s);
            // The sending class's own reads first, so a pair found in one class names it alone.
            // Every reader visited is a step, so MaxSteps bounds the whole search.
            var own = su.Identity.Count + su.Files.Count > 0;
            foreach (var r in own ? readers.Where(k => k != s).Prepend(s) : readers)
            {
                if (++scanner.ClassSteps > MaxSteps) break;
                var ru = uses[r];
                if (ru.Identity.Keys.All(k => reported.Contains((Classes.IdentitySend, k, s)))
                    && ru.Files.Keys.All(k => reported.Contains((Classes.LogSend, k, s)))) continue;
                if (r != s)
                {
                    var theirs = Reaching(r);
                    var (big, small) = mine.Count >= theirs.Count ? (mine, theirs) : (theirs, mine);
                    scanner.ClassSteps += small.Count;
                    if (!big.Overlaps(small)) continue;
                }
                var at = r == s ? "" : $" in {r}";
                var hosts = su.Hosts.Concat(ru.Hosts).Distinct().OrderBy(h => h, StringComparer.Ordinal).Take(6).ToList();
                var context = hosts.Count == 0 ? null : "hosts: " + string.Join(", ", hosts);
                foreach (var (kind, src) in ru.Identity)
                    if (reported.Add((Classes.IdentitySend, kind, s))) Add(Classes.IdentitySend, $"{kind}: {src}{at}, sent by {su.Send}", s, context);
                foreach (var (kind, src) in ru.Files)
                    if (reported.Add((Classes.LogSend, kind, s))) Add(Classes.LogSend, $"{kind}: {src}{at}, sent by {su.Send}", s, context);
            }
            if (scanner.ClassSteps > MaxSteps)
            {
                Add(Classes.Unreadable, "calls between classes too many to follow for identity-send and log-send", null,
                    $"{uses.Count} classes, {senders.Count} sending, {readers.Count} reading; the scan's {MaxSteps:N0} steps are spent");
                break;
            }
        }
    }

    ClassUse Use(string where)
    {
        var outer = where.Split("::")[0].Split('/')[0];
        if (!uses.TryGetValue(outer, out var u)) uses[outer] = u = new ClassUse(outer);
        return u;
    }

    // The outermost class of a method this assembly defines, called or named (ldftn) by a body.
    string CalleeClass(EntityHandle h)
    {
        try
        {
            if (h.Kind == HandleKind.MethodSpecification) h = md.GetMethodSpecification((MethodSpecificationHandle)h).Method;
            if (h.Kind != HandleKind.MethodDefinition) return null;
            var mh = (MethodDefinitionHandle)h;
            if (outerOf.TryGetValue(mh, out var known)) return known;
            string outer = null;  // stays null, and is cached so, for a name that does not decode
            try { outer = Names.Method(md, mh).Split("::")[0].Split('/')[0]; }
            catch (Exception e) when (e is not OutOfMemoryException) { }
            if (outer != null && !uses.ContainsKey(outer)) uses[outer] = new ClassUse(outer);
            return outerOf[mh] = outer;
        }
        catch (Exception e) when (e is not OutOfMemoryException) { return null; }
    }

    // The calls (arg: a string loaded just before a call; nums: the integer constants loaded by the
    // one or two instructions just before it, last first; at: the call's offset), the string
    // literals and the offsets a branch or switch jumps to, in one method body. A body that stops
    // decoding partway keeps what was read before that, and counts as undecodable.
    (List<(EntityHandle h, string arg, (int? last, int? prev) nums, int at)> calls, List<string> strings, HashSet<int> targets) ReadBody(MethodDefinition m)
    {
        var calls = new List<(EntityHandle h, string arg, (int? last, int? prev) nums, int at)>();
        var strings = new List<string>();
        var targets = new HashSet<int>();
        try
        {
            var il = pe.GetMethodBody(m.RelativeVirtualAddress).GetILReader();
            string loaded = null;  // the string the previous instruction loaded, if it was ldstr
            (int? last, int? prev) nums = (null, null);  // integer constants the previous instructions loaded
            while (il.RemainingBytes > 0)
            {
                int at = il.Offset;
                ushort code = il.ReadByte();
                if (code == 0xFE) code = (ushort)(0xFE00 | il.ReadByte());
                if (!Ops.TryGetValue(code, out var ot)) throw new BadImageFormatException($"opcode {code:X}");
                var before = loaded;
                loaded = null;
                var numsBefore = nums;
                int? num = code is >= 0x15 and <= 0x1E ? code - 0x16 : null;  // ldc.i4.m1 to ldc.i4.8
                switch (ot)
                {
                    case OperandType.InlineNone: break;
                    case OperandType.ShortInlineBrTarget: { int d = il.ReadSByte(); targets.Add(il.Offset + d); break; }
                    case OperandType.InlineBrTarget: { int d = il.ReadInt32(); targets.Add(il.Offset + d); break; }
                    case OperandType.ShortInlineI: case OperandType.ShortInlineVar:
                        { var b = il.ReadByte(); if (code == 0x1F) num = (sbyte)b; break; }  // ldc.i4.s
                    case OperandType.InlineVar: il.ReadUInt16(); break;
                    case OperandType.InlineI8: case OperandType.InlineR: il.ReadInt64(); break;
                    case OperandType.InlineSwitch:
                    {
                        // Each target is relative to the end of the whole instruction.
                        int n = il.ReadInt32();
                        if (n < 0 || n > il.RemainingBytes / 4) throw new BadImageFormatException($"switch with {n} targets");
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
                        calls.Add((MetadataTokens.EntityHandle(il.ReadInt32()), code == 0x28 ? before : null,
                            code == 0x28 ? numsBefore : (null, null), at));  // 0x28: call
                        break;
                    case OperandType.InlineI:
                        { var v = il.ReadInt32(); if (code == 0x20) num = v; break; }  // ldc.i4
                    default: il.ReadInt32(); break;
                }
                nums = num is { } value ? (value, numsBefore.last) : (null, null);
            }
        }
        catch (Exception e) when (e is BadImageFormatException or ArgumentException or InvalidCastException)
        {
            undecodable++;
            scanner.CountUndecodable();
        }
        return (calls, strings, targets);
    }

    // What one method's calls reach, read together with the strings the method loads. A call
    // whose metadata does not decode is skipped, and the calls after it are still read.
    void Calls(string where, List<(EntityHandle h, string arg, (int? last, int? prev) nums, int at)> calls, List<string> strings, HashSet<int> targets)
    {
        string context = Context(strings);
        // Joined, so Process.Start("cmd.exe", "/c ...") reads as one command line.
        bool shell = Rules.ShellMatch(string.Join(" ", strings)).Success;
        string send = null;   // the first call in this method that sends data out
        bool reads = false;   // whether this method also reads local files
        foreach (var s in strings)
        {
            if (Rules.PersonalFileString(s) is { } fk) Use(where).Files.TryAdd(fk, $"\"{Clip(s, 60)}\"");
            foreach (var host in Rules.HostsIn(s)) Use(where).Hosts.Add(host);
        }
        foreach (var (h, arg, nums, at) in calls)
        {
            if (CalleeClass(h) is { } callee && callee != Use(where).Name) Use(where).Calls.Add(callee);
            (string type, string member, string first)? target;
            EntityHandle refHandle;
            try { target = Resolve(h, out refHandle); }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                Add(Classes.Unreadable, "calls whose metadata does not decode", null, $"first: {where}, {Describe(e)}");
                continue;
            }
            if (target == null) continue;
            calledRefs.Add(refHandle);
            var (type, member, first) = target.Value;
            var what = $"{Rules.StripGeneric(type)}::{member}";
            // Process.Start(string) handed a fixed web address and nothing else opens the
            // browser, as Application.OpenURL does, and is a note like it. A call that a branch
            // lands on can be reached with another string, as in `p ?? "https://..."`.
            if (type == "System.Diagnostics.Process" && member == "Start" && first == "System.String"
                && ParamCount(refHandle) == 1 && arg != null && !targets.Contains(at)
                && Rules.WebAddress.IsMatch(arg))
            {
                Add(Classes.OpenUrl, what + " (web address)", where, Clip(arg, 100));
                continue;
            }
            foreach (var c in Rules.Call(type, member, first))
            {
                if (c == Classes.Process && shell) Add(c, what + " (shell command in the same method)", where, context);
                else Add(c, what, where, context);
            }
            if (Rules.ScriptHost(type) is { } engine) Add(Classes.ScriptHost, $"{engine}: {what}", where, context);
            if (Rules.ReachCall(type, member) is ({ } rc, { } rk)) Add(rc, $"{rk}: {what}", where, context);
            // GetFolderPath(folder) has the folder last; GetFolderPath(folder, option) one before.
            if (member == "GetFolderPath"
                && Rules.ReachFolder(type, member, ParamCount(refHandle) == 2 ? nums.prev : nums.last) is ({ } fc, { } fk))
                Add(fc, $"{fk}: {what} (startup folder)", where, context);
            if (send == null && Rules.Sends(type, member)) { send = what; Use(where).Send ??= what; }
            if (Rules.IdentityKind(type, member) is { } ik) Use(where).Identity.TryAdd(ik, what);
            if (Rules.PersonalFileKind(type, member) is { } pk) Use(where).Files.TryAdd(pk, what);
            if (Rules.ReadsLocalFiles(type, member, first)) reads = true;
        }
        // Like the shell check: a file read and a send in one method reads as one upload.
        if (send != null && reads) Add(Classes.FileUpload, send + " (reads local files in the same method)", where, context);
    }

    // 2. References the IL walk did not reach (attributes, ldtoken, a body that failed).
    void UncalledReferences() => Each("references", md.MemberReferences, h =>
    {
        if (calledRefs.Contains(h)) return;
        var target = Resolve(h, out _);
        if (target == null) return;
        var what = $"{Rules.StripGeneric(target.Value.type)}::{target.Value.member}";
        foreach (var c in Rules.Call(target.Value.type, target.Value.member, target.Value.first))
            Add(c, what, "(referenced, no call found)", null);
        if (Rules.ScriptHost(target.Value.type) is { } engine) Add(Classes.ScriptHost, $"{engine}: {what}", "(referenced, no call found)", null);
        if (Rules.ReachCall(target.Value.type, target.Value.member) is ({ } rc, { } rk)) Add(rc, $"{rk}: {what}", "(referenced, no call found)", null);
    });

    // 3. Every string literal in the user-string heap. The heap is walked entry by entry, each
    // found from the length of the one before, so one wrong length hides the entries after it:
    // one that runs past the heap's end stops the walk, and one that stays inside reads on from
    // the wrong place. A method reads its strings at their own offsets, so in a sound heap the walk
    // returns every string a method loads; each it did not is checked on its own.
    void StringHeap()
    {
        int heap = md.GetHeapSize(HeapIndex.UserString);
        var walked = new HashSet<string>();
        if (heap > 1)
        {
            try
            {
                var us = MetadataTokens.UserStringHandle(1);
                while (!us.IsNil && MetadataTokens.GetHeapOffset(us) < heap)
                {
                    var s = md.GetUserString(us);
                    walked.Add(s);
                    firstUse.TryGetValue(s, out var where);
                    Strings(s, where ?? "(string heap)");
                    us = md.GetNextHandle(us);
                }
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                Add(Classes.Unreadable, "string heap pass stopped partway", null, Describe(e));
            }
        }
        var missed = firstUse.Where(p => !walked.Contains(p.Key)).ToList();
        if (missed.Count > 0)
            Add(Classes.Unreadable, "strings methods load that the string heap walk does not return", null,
                $"{missed.Count} strings; first in {missed[0].Value}");
        foreach (var (s, where) in missed) Strings(s, where);
    }

    void Strings(string s, string where)
    {
        foreach (var (c, what) in Rules.String(s))
            Add(c, what, where, Clip(s, 100));
    }

    // 4. Embedded resources.
    void Resources()
    {
        var resDir = pe.PEHeaders.CorHeader?.ResourcesDirectory ?? default;
        Each("resources", md.ManifestResources, rh =>
        {
            var res = md.GetManifestResource(rh);
            if (!res.Implementation.IsNil || resDir.Size == 0) return;
            var name = md.GetString(res.Name);
            byte[] data;
            try
            {
                var r = pe.GetSectionData(resDir.RelativeVirtualAddress).GetReader();
                r.Offset = checked((int)res.Offset);
                int len = r.ReadInt32();
                data = r.ReadBytes(Math.Min(len, r.RemainingBytes));
            }
            catch (Exception) { Add(Classes.Obfuscation, $"resource {name} does not read", null, null); return; }
            if (data.Length >= 2 && data[0] == 'M' && data[1] == 'Z')
                Add(Classes.EmbeddedAssembly, $"resource {name} is a Windows executable", null, $"{data.Length:N0} bytes");
            else if (name.Contains("costura", StringComparison.OrdinalIgnoreCase) && name.EndsWith(".compressed", StringComparison.OrdinalIgnoreCase))
                Add(Classes.EmbeddedAssembly, $"resource {name} (Costura, deflated)", null, $"{data.Length:N0} bytes");
            else if (data.Length >= 16384 && !Rules.KnownCompressed(data))
            {
                var e = Entropy(data);
                if (e >= 7.5) Add(Classes.HighEntropyResource, $"resource {name}", null, $"{data.Length:N0} bytes, {e:F2} bits/byte");
            }
        });
    }

    // 5. Names a compiler would not produce, obfuscator markers, script host types, and the
    // namespaces the assembly defines.
    void TypesAndNames()
    {
        int names = 0, weird = 0;
        void Name(string n) { names++; if (Rules.WeirdName(n)) weird++; }
        // A script host's types defined here (the library itself, or one merged or compiled in,
        // whose calls are then internal) or referenced with no call found above (typeof, dynamic):
        // the first type per engine.
        var hostTypes = new HashSet<(string how, string engine)>();
        void HostType(string how, string type)
        {
            if (Rules.ScriptHost(type) is { } engine && hostTypes.Add((how, engine)))
                Add(Classes.ScriptHost, $"{engine}: {how} {type}", null, null);
        }
        // The namespaces the assembly defines types in, for matching a mod against other items
        // (a repost keeps its original's code). Nested types carry no namespace of their own.
        var namespaces = new SortedSet<string>(StringComparer.Ordinal);
        Each("types", md.TypeDefinitions, th =>
        {
            var td = md.GetTypeDefinition(th);
            var n = md.GetString(td.Name);
            if (td.GetDeclaringType().IsNil && md.GetString(td.Namespace) is { Length: > 0 } ns) namespaces.Add(ns);
            Name(n);
            var marker = Rules.ObfuscatorMarker(n);
            if (marker != null) Add(Classes.Obfuscation, $"type {Names.TypeDef(md, th)} ({marker})", null, null);
            HostType("defines", Names.TypeDef(md, th));
        });
        Each("method names", md.MethodDefinitions, mh => Name(md.GetString(md.GetMethodDefinition(mh).Name)));
        Each("field names", md.FieldDefinitions, fh => Name(md.GetString(md.GetFieldDefinition(fh).Name)));
        Each("type references", md.TypeReferences, th =>
        {
            var marker = Rules.ObfuscatorMarker(md.GetString(md.GetTypeReference(th).Name));
            if (marker != null) Add(Classes.Obfuscation, $"references {Names.TypeRef(md, th)} ({marker})", null, null);
            HostType("references", Names.TypeRef(md, th));
        });
        if (weird >= 5 && weird * 20 >= names)
            Add(Classes.Obfuscation, $"{weird} of {names} names unprintable", null, null);
        foreach (var ns in namespaces) Add(Classes.Namespace, ns, null, null);
    }

    (string type, string member, string first)? Resolve(EntityHandle h, out EntityHandle refHandle)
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
                HandleKind.TypeSpecification => Spec((TypeSpecificationHandle)mr.Parent),
                _ => null,
            };
        }
        catch (BadImageFormatException) { return null; }
        if (type == null) return null;
        string first = null;
        if (mr.GetKind() == MemberReferenceKind.Method)
        {
            try { var ms = sig.Decode(md, mr.Signature, () => mr.DecodeMethodSignature(sig, null)); if (ms.ParameterTypes.Length > 0) first = ms.ParameterTypes[0]; }
            catch (BadImageFormatException) { }
        }
        return (type, md.GetString(mr.Name), first);
    }

    string Spec(TypeSpecificationHandle h)
    {
        var spec = md.GetTypeSpecification(h);
        return sig.Decode(md, spec.Signature, () => spec.DecodeSignature(sig, null));
    }

    int ParamCount(EntityHandle h)
    {
        var mr = md.GetMemberReference((MemberReferenceHandle)h);
        try { return sig.Decode(md, mr.Signature, () => mr.DecodeMethodSignature(sig, null)).ParameterTypes.Length; }
        catch (BadImageFormatException) { return -1; }
    }

    static string Context(List<string> strings)
    {
        var picked = strings.Where(s => s.Trim().Length >= 3).Distinct().Take(4).Select(s => Clip(s, 60)).ToList();
        return picked.Count == 0 ? null : string.Join(" | ", picked);
    }

    public static string Describe(Exception e) => $"{e.GetType().Name}: {Clip(e.Message, 100)}";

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
