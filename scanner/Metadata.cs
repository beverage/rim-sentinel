using System.Collections.Immutable;
using System.Reflection.Metadata;

static class Names
{
    public static string Join(string ns, string name) => string.IsNullOrEmpty(ns) ? name : ns + "." + name;

    public static string TypeDef(MetadataReader md, TypeDefinitionHandle h)
    {
        var td = md.GetTypeDefinition(h);
        var decl = td.GetDeclaringType();
        var name = md.GetString(td.Name);
        return decl.IsNil ? Join(md.GetString(td.Namespace), name) : TypeDef(md, decl) + "/" + name;
    }

    public static string TypeRef(MetadataReader md, TypeReferenceHandle h)
    {
        var tr = md.GetTypeReference(h);
        var name = md.GetString(tr.Name);
        return tr.ResolutionScope.Kind == HandleKind.TypeReference
            ? TypeRef(md, (TypeReferenceHandle)tr.ResolutionScope) + "/" + name
            : Join(md.GetString(tr.Namespace), name);
    }

    public static string Method(MetadataReader md, MethodDefinitionHandle h)
    {
        var m = md.GetMethodDefinition(h);
        return TypeDef(md, m.GetDeclaringType()) + "::" + md.GetString(m.Name);
    }
}

sealed class Sig : ISignatureTypeProvider<string, object>
{
    public string GetPrimitiveType(PrimitiveTypeCode c) => "System." + c;
    public string GetTypeFromDefinition(MetadataReader r, TypeDefinitionHandle h, byte k) => Names.TypeDef(r, h);
    public string GetTypeFromReference(MetadataReader r, TypeReferenceHandle h, byte k) => Names.TypeRef(r, h);
    public string GetTypeFromSpecification(MetadataReader r, object ctx, TypeSpecificationHandle h, byte k) => r.GetTypeSpecification(h).DecodeSignature(this, ctx);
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
