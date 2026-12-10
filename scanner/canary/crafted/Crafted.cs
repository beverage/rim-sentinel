// Malformed assemblies for the scanner's canary, each built to hit one way crafted metadata can
// stop a scan or hide what it finds: a loop the scanner's name and signature readers would follow
// forever, one signature nested deeper than a stack holds, a count that breaks an allocation (in
// a method body, and in the metadata root), a P/Invoke entry that does not decode on a method
// that is not P/Invoke, and string heap lengths that hide the strings after them, one running
// past the heap's end and read after an alert was already found, one staying inside it. Where a
// bad part of the metadata sits in a method, the method starts a shell command after it, which
// the scan must still find there; a broken instruction has nothing after it, since IL cannot be
// read past one. One more, at the deepest signature the scanner decodes, is well formed. A mod can
// ship any of the malformed ones to blind a scanner that stops on them. Nothing here is loaded
// or run: the files are written for the scanner to read.
// Usage: crafted <output folder>
using System.Collections.Immutable;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;

if (args.Length != 1) { Console.Error.WriteLine("usage: crafted <output folder>"); return 2; }
var dir = args[0];
Directory.CreateDirectory(dir);

// A type nested in itself, so naming it or its method never ends, with a method that starts a
// shell command.
{
    var a = new Asm("SelfNested");
    var start = a.ProcessStart();
    var loop = a.Type("Crafted", "Loop", firstMethod: 1);
    var il = a.NewIL();
    a.StartShell(il, start);
    il.OpCode(ILOpCode.Ret);
    a.Method("Run", a.Body(il), a.VoidSig());
    a.Md.AddNestedType(loop, loop);
    a.Write(dir, "self-nested.dll");
}

// A type reference whose scope is itself, referenced by a member no method calls.
{
    var a = new Asm("SelfScoped");
    var self = MetadataTokens.TypeReferenceHandle(a.Md.GetRowCount(TableIndex.TypeRef) + 1);
    var tr = a.Md.AddTypeReference(self, a.Md.GetOrAddString("Crafted"), a.Md.GetOrAddString("Scope"));
    a.Md.AddMemberReference(tr, a.Md.GetOrAddString("Run"), a.VoidSig());
    a.Type("Crafted", "Holder", firstMethod: 1);
    a.Write(dir, "self-scoped-ref.dll");
}

// A type specification whose signature carries itself as a custom modifier, the parent of a
// member a method calls before it starts a shell command.
{
    var a = new Asm("SelfSpec");
    var start = a.ProcessStart();
    var spec = new BlobBuilder();
    spec.WriteByte((byte)SignatureTypeCode.OptionalModifier);
    spec.WriteCompressedInteger(CodedIndex.TypeDefOrRefOrSpec(MetadataTokens.TypeSpecificationHandle(1)));
    spec.WriteByte((byte)SignatureTypeCode.Int32);
    var ts = a.Md.AddTypeSpecification(a.Md.GetOrAddBlob(spec));
    var member = a.Md.AddMemberReference(ts, a.Md.GetOrAddString("Run"), a.VoidSig());
    a.Type("Crafted", "SpecCaller", firstMethod: 1);
    var il = a.NewIL();
    il.Call(member);
    a.StartShell(il, start);
    il.OpCode(ILOpCode.Ret);
    a.Method("Call", a.Body(il), a.VoidSig());
    a.Write(dir, "self-spec.dll");
}

// A member reference whose signature nests 200,000 pointer types in one blob, called by a
// method before it starts a shell command: a decoder that recurses once for each runs out of
// stack.
{
    var a = new Asm("DeepSig");
    var start = a.ProcessStart();
    var corlib = MetadataTokens.AssemblyReferenceHandle(1);
    var thing = a.Md.AddTypeReference(corlib, a.Md.GetOrAddString("System"), a.Md.GetOrAddString("Thing"));
    var sig = new BlobBuilder();
    sig.WriteByte(0x00);  // a static method's calling convention
    sig.WriteCompressedInteger(1);
    sig.WriteByte((byte)SignatureTypeCode.Void);
    for (int i = 0; i < 200_000; i++) sig.WriteByte((byte)SignatureTypeCode.Pointer);
    sig.WriteByte((byte)SignatureTypeCode.Int32);
    var member = a.Md.AddMemberReference(thing, a.Md.GetOrAddString("Run"), a.Md.GetOrAddBlob(sig));
    a.Type("Crafted", "DeepCaller", firstMethod: 1);
    var il = a.NewIL();
    il.Call(member);
    a.StartShell(il, start);
    il.OpCode(ILOpCode.Ret);
    a.Method("Call", a.Body(il), a.VoidSig());
    a.Write(dir, "deep-sig.dll");
}

// Process.Start(string) handed a web address, referenced with a signature of exactly 4,096 bytes,
// the most the scanner decodes: its return type is an int nested in over 4,000 pointer types, and
// its one parameter, a string, comes after them. Only a decode that reaches the parameter makes
// the call open a web address (an open-url note) and not a process (an alert), and a host whose
// stack cannot hold that decode fails the self-test, not a mod's scan.
{
    var a = new Asm("NearLimit");
    var process = a.Process();
    var sig = new BlobBuilder();
    sig.WriteByte(0x00);  // a static method's calling convention
    sig.WriteCompressedInteger(1);
    while (sig.Count < 4094) sig.WriteByte((byte)SignatureTypeCode.Pointer);
    sig.WriteByte((byte)SignatureTypeCode.Int32);
    sig.WriteByte((byte)SignatureTypeCode.String);
    var start = a.Md.AddMemberReference(process, a.Md.GetOrAddString("Start"), a.Md.GetOrAddBlob(sig));
    a.Type("Crafted", "NearLimit", firstMethod: 1);
    var il = a.NewIL();
    il.LoadString(a.Md.GetOrAddUserString("https://example.org/canary"));
    il.Call(start);
    il.OpCode(ILOpCode.Pop);
    il.OpCode(ILOpCode.Ret);
    a.Method("Call", a.Body(il), a.VoidSig());
    a.Write(dir, "near-limit-sig.dll");
}

// A method that starts a shell command and carries an ImplMap row (a P/Invoke entry) naming a
// module reference the assembly does not have. The runtime ignores the row on a method that is
// not P/Invoke.
{
    var a = new Asm("BadImport");
    var start = a.ProcessStart();
    a.Type("Crafted", "BadImport", firstMethod: 1);
    var il = a.NewIL();
    a.StartShell(il, start);
    il.OpCode(ILOpCode.Ret);
    a.Method("Run", a.Body(il), a.VoidSig());
    a.Md.AddMethodImport(MetadataTokens.MethodDefinitionHandle(1), MethodImportAttributes.None,
        a.Md.GetOrAddString("Run"), MetadataTokens.ModuleReferenceHandle(1));
    a.Write(dir, "bad-import.dll");
}

// A switch whose target count is negative: -1 targets.
{
    var a = new Asm("BadSwitch");
    a.Type("Crafted", "Switch", firstMethod: 1);
    var il = a.NewIL();
    il.OpCode(ILOpCode.Ldc_i4_0);
    il.CodeBuilder.WriteByte((byte)ILOpCode.Switch);
    il.CodeBuilder.WriteInt32(-1);
    il.OpCode(ILOpCode.Ret);
    a.Method("Branch", a.Body(il), a.VoidSig());
    a.Write(dir, "bad-switch.dll");
}

// A metadata root that counts -1 streams. The count is the two bytes before the first stream
// header, which is #~'s: an offset, a size, then its name.
{
    var a = new Asm("BadStreamCount");
    a.Type("Crafted", "Empty", firstMethod: 1);
    var bytes = a.Bytes();
    int at = bytes.AsSpan().IndexOf("#~\0\0"u8) - 10;
    if (at < 0 || BitConverter.ToInt16(bytes, at) != 5) throw new InvalidOperationException("no stream count before #~");
    BitConverter.GetBytes((short)-1).CopyTo(bytes, at);
    File.WriteAllBytes(Path.Combine(dir, "bad-stream-count.dll"), bytes);
}

// A method that starts a shell command, which the scanner reports as an alert, and before that
// command's text in the string heap, a string no method loads whose length runs past the heap's
// end: the heap is read in a later pass, and the walk stops at the bad entry.
{
    var a = new Asm("LatePass");
    var start = a.ProcessStart();
    a.Type("Crafted", "Starter", firstMethod: 1);
    a.Md.GetOrAddUserString("zzzz");
    var il = a.NewIL();
    a.StartShell(il, start);
    il.OpCode(ILOpCode.Ret);
    a.Method("Start", a.Body(il), a.VoidSig());
    var bytes = a.Bytes();
    // The entry is its length (4 characters, 2 bytes each, plus a terminal byte: 9), then "zzzz".
    var entry = new byte[] { 9, (byte)'z', 0, (byte)'z', 0, (byte)'z', 0, (byte)'z', 0 };
    int at = bytes.AsSpan().IndexOf(entry);
    if (at < 0) throw new InvalidOperationException("no unused user string");
    bytes[at] = 0x7F;
    File.WriteAllBytes(Path.Combine(dir, "late-pass.dll"), bytes);
}

// A string no method loads, ahead of a webhook address a method does load. The first entry's
// length is set to cover both entries, which stays inside the heap: a walk reads one string of
// misaligned characters where the two were, then goes on from the entry after them. Both strings
// are 64 characters or more, so each length takes two bytes and the address's characters sit an
// odd number of bytes from the first string's.
{
    var a = new Asm("Desync");
    a.Type("Crafted", "Sender", firstMethod: 1);
    var unused = new string('q', 64);
    a.Md.GetOrAddUserString(unused);
    var hook = "https://discord.com/api/webhooks/0/canary-" + new string('w', 30);
    var il = a.NewIL();
    il.LoadString(a.Md.GetOrAddUserString(hook));
    il.OpCode(ILOpCode.Pop);
    il.OpCode(ILOpCode.Ret);
    a.Method("Send", a.Body(il), a.VoidSig());
    var bytes = a.Bytes();
    int unusedBytes = 2 * unused.Length + 1, hookBytes = 2 * hook.Length + 1;
    var entry = new byte[] { (byte)(0x80 | unusedBytes >> 8), (byte)unusedBytes, (byte)'q', 0, (byte)'q', 0 };
    int at = bytes.AsSpan().IndexOf(entry);
    if (at < 0) throw new InvalidOperationException("no unused user string");
    int both = unusedBytes + 2 + hookBytes;
    bytes[at] = (byte)(0x80 | both >> 8);
    bytes[at + 1] = (byte)both;
    File.WriteAllBytes(Path.Combine(dir, "desync.dll"), bytes);
}

Console.WriteLine($"wrote 10 crafted assemblies to {dir}");
return 0;

// One assembly under construction: a module, an assembly, a reference to mscorlib's Object, and
// the <Module> type, in the order the tables need them.
sealed class Asm
{
    public readonly MetadataBuilder Md = new();
    public readonly TypeReferenceHandle Object;
    readonly string name;
    readonly BlobBuilder bodies = new();
    readonly MethodBodyStreamEncoder encoder;

    public Asm(string name)
    {
        this.name = name;
        encoder = new MethodBodyStreamEncoder(bodies);
        Md.AddModule(0, Md.GetOrAddString(name + ".dll"), Md.GetOrAddGuid(Guid.Empty), default, default);
        Md.AddAssembly(Md.GetOrAddString(name), new Version(1, 0, 0, 0), default, default, 0, AssemblyHashAlgorithm.Sha1);
        var corlib = Md.AddAssemblyReference(Md.GetOrAddString("mscorlib"), new Version(4, 0, 0, 0), default,
            Md.GetOrAddBlob(new byte[] { 0xB7, 0x7A, 0x5C, 0x56, 0x19, 0x34, 0xE0, 0x89 }), 0, default);
        Object = Md.AddTypeReference(corlib, Md.GetOrAddString("System"), Md.GetOrAddString("Object"));
        Md.AddTypeDefinition(0, default, Md.GetOrAddString("<Module>"), default,
            MetadataTokens.FieldDefinitionHandle(1), MetadataTokens.MethodDefinitionHandle(1));
    }

    public TypeDefinitionHandle Type(string ns, string type, int firstMethod) =>
        Md.AddTypeDefinition(TypeAttributes.Public | TypeAttributes.Class, Md.GetOrAddString(ns), Md.GetOrAddString(type),
            Object, MetadataTokens.FieldDefinitionHandle(1), MetadataTokens.MethodDefinitionHandle(firstMethod));

    public void Method(string method, int body, BlobHandle sig) =>
        Md.AddMethodDefinition(MethodAttributes.Public | MethodAttributes.Static | MethodAttributes.HideBySig,
            MethodImplAttributes.IL, Md.GetOrAddString(method), sig, body, default);

    public BlobHandle VoidSig()
    {
        var b = new BlobBuilder();
        new BlobEncoder(b).MethodSignature().Parameters(0, r => r.Void(), p => { });
        return Md.GetOrAddBlob(b);
    }

    // System.Diagnostics.Process, from a reference to System.
    public TypeReferenceHandle Process()
    {
        var system = Md.AddAssemblyReference(Md.GetOrAddString("System"), new Version(4, 0, 0, 0), default,
            Md.GetOrAddBlob(new byte[] { 0xB7, 0x7A, 0x5C, 0x56, 0x19, 0x34, 0xE0, 0x89 }), 0, default);
        return Md.AddTypeReference(system, Md.GetOrAddString("System.Diagnostics"), Md.GetOrAddString("Process"));
    }

    // Process.Start(string).
    public MemberReferenceHandle ProcessStart()
    {
        var process = Process();
        var sig = new BlobBuilder();
        new BlobEncoder(sig).MethodSignature().Parameters(1, r => r.Type().Type(process, false), p => p.AddParameter().Type().String());
        return Md.AddMemberReference(process, Md.GetOrAddString("Start"), Md.GetOrAddBlob(sig));
    }

    // Process.Start("cmd.exe /c echo canary"), its result dropped: a process alert in the method.
    public void StartShell(InstructionEncoder il, MemberReferenceHandle start)
    {
        il.LoadString(Md.GetOrAddUserString("cmd.exe /c echo canary"));
        il.Call(start);
        il.OpCode(ILOpCode.Pop);
    }

    public InstructionEncoder NewIL() => new(new BlobBuilder());
    public int Body(InstructionEncoder il) => encoder.AddMethodBody(il);

    public byte[] Bytes()
    {
        var pe = new ManagedPEBuilder(PEHeaderBuilder.CreateLibraryHeader(), new MetadataRootBuilder(Md), bodies,
            deterministicIdProvider: content => new BlobContentId(Guid.Empty, 0x0BADC0DE));
        var b = new BlobBuilder();
        pe.Serialize(b);
        return b.ToArray();
    }

    public void Write(string dir, string file) => File.WriteAllBytes(Path.Combine(dir, file), Bytes());
}
