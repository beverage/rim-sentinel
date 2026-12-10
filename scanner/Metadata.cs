using System.Collections.Immutable;
using System.Reflection.Metadata;

// Metadata past a limit the scanner reads to. A chain that leads back to itself (a type nested in
// itself, a type reference whose scope leads back to it, a type specification that holds itself)
// stops at MaxDepth, and signatures stop at Sig.MaxBytes, instead of recursing until the process
// dies: a stack overflow cannot be caught. It is not a BadImageFormatException, so the catches
// that skip one reference that does not decode let it through, to be reported.
sealed class MetadataLimitException(string message) : Exception(message);

static class Names
{
    public const int MaxDepth = 64;

    public static string Join(string ns, string name) => string.IsNullOrEmpty(ns) ? name : ns + "." + name;

    public static string TypeDef(MetadataReader md, TypeDefinitionHandle h, int depth = 0)
    {
        if (depth > MaxDepth) throw new MetadataLimitException($"declaring types nest more than {MaxDepth} deep");
        var td = md.GetTypeDefinition(h);
        var decl = td.GetDeclaringType();
        var name = md.GetString(td.Name);
        return decl.IsNil ? Join(md.GetString(td.Namespace), name) : TypeDef(md, decl, depth + 1) + "/" + name;
    }

    public static string TypeRef(MetadataReader md, TypeReferenceHandle h, int depth = 0)
    {
        if (depth > MaxDepth) throw new MetadataLimitException($"type reference scopes nest more than {MaxDepth} deep");
        var tr = md.GetTypeReference(h);
        var name = md.GetString(tr.Name);
        return tr.ResolutionScope.Kind == HandleKind.TypeReference
            ? TypeRef(md, (TypeReferenceHandle)tr.ResolutionScope, depth + 1) + "/" + name
            : Join(md.GetString(tr.Namespace), name);
    }

    public static string Method(MetadataReader md, MethodDefinitionHandle h)
    {
        var m = md.GetMethodDefinition(h);
        return TypeDef(md, m.GetDeclaringType()) + "::" + md.GetString(m.Name);
    }
}

// Every signature the scanner reads is decoded through Decode, which bounds the decoder's stack.
sealed class Sig : ISignatureTypeProvider<string, object>
{
    // The decoder recurses once for each type nested in a signature and has no limit of its own,
    // and a type specification inside a signature starts another signature. Each nested type
    // takes at least one byte, so bounding the bytes of the signatures being decoded, each inside
    // the one before, bounds the recursion. A wide signature (many parameters, little nesting)
    // counts the same, so one past the bound is reported as unreadable as well; the longest single
    // signature in the 1,435 distinct Workshop assemblies this was measured on (2026-12-10) is
    // 178 bytes. The canary decodes one at the bound, so a host whose stack cannot hold it fails
    // its self-test.
    public const int MaxBytes = 4096;
    int depth, bytes;  // signatures being decoded, each inside the one before, and their bytes

    public T Decode<T>(MetadataReader r, BlobHandle blob, Func<T> decode)
    {
        int length = r.GetBlobReader(blob).Length;
        depth++;
        bytes += length;
        try
        {
            if (depth > Names.MaxDepth) throw new MetadataLimitException($"signatures nest more than {Names.MaxDepth} deep");
            if (bytes > MaxBytes) throw new MetadataLimitException($"signatures nest through {bytes} bytes, more than {MaxBytes}");
            return decode();
        }
        finally { depth--; bytes -= length; }
    }

    public string GetPrimitiveType(PrimitiveTypeCode c) => "System." + c;
    public string GetTypeFromDefinition(MetadataReader r, TypeDefinitionHandle h, byte k) => Names.TypeDef(r, h);
    public string GetTypeFromReference(MetadataReader r, TypeReferenceHandle h, byte k) => Names.TypeRef(r, h);
    public string GetTypeFromSpecification(MetadataReader r, object ctx, TypeSpecificationHandle h, byte k)
    {
        var spec = r.GetTypeSpecification(h);
        return Decode(r, spec.Signature, () => spec.DecodeSignature(this, ctx));
    }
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
