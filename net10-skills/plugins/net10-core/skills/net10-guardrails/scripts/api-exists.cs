#!/usr/bin/env dotnet
// Does an API exist for this project's target framework? Answers from the installed reference
// assemblies (shared framework packs + the project's NuGet packages), not from model memory.
//
//   dotnet run api-exists.cs -- Queryable.FullJoin
//   dotnet run api-exists.cs -- System.Text.Json.JsonNamingPolicy.PascalCase --project src/Api/Api.csproj
//   dotnet run api-exists.cs -- AsyncValidationAttribute --tfm net10.0
//
// Query forms: Type | Type.Member | Namespace.Type | Namespace.Type.Member (generic arity optional).
// Type.Member also matches extension methods whose receiver is Type (or a generic T constrained to Type).
// Exit code: 0 = found, 1 = not found, 2 = usage error.
#:property TargetFramework=net10.0
#:property PublishAot=false

using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text.Json;
using System.Text.RegularExpressions;

var query = args.FirstOrDefault(a => !a.StartsWith("--"));
if (query is null)
{
    Console.Error.WriteLine("usage: dotnet run api-exists.cs -- <Type[.Member]> [--tfm net10.0] [--project path.csproj]");
    return 2;
}

string tfm = Option("--tfm") ?? "net10.0";
string? project = Option("--project");

var parts = query.Split('.');
string typeOnlyName = parts[^1];                                         // query read as a type
string member = parts.Length > 1 ? parts[^1] : "";                       // query read as Type.Member
string memberTypeName = parts.Length > 1 ? parts[^2] : "";
string memberTypePrefix = parts.Length > 1 ? string.Join('.', parts[..^1]) : "";

var dlls = new List<string>();
dlls.AddRange(FrameworkReferenceAssemblies(tfm));
dlls.AddRange(PackageAssemblies(project, tfm));

var hits = new List<string>();
foreach (var dll in dlls.Distinct())
{
    try { Scan(dll); } catch (BadImageFormatException) { }
}

if (hits.Count == 0)
{
    Console.WriteLine($"NOT FOUND for {tfm}: {query}");
    Console.WriteLine($"  searched {dlls.Count} reference assemblies (framework packs" +
                      (project is null ? ", all cached NuGet packages" : $", packages of {project}") + ")" +
                      ", including extension methods on that type");
    Console.WriteLine("  -> treat it as missing on this target; see net10-guardrails for the .NET 10 alternative.");
    if (member.Length > 0)
        Console.WriteLine($"  note: extension methods are matched on their declared receiver. For builders, retry with the interface\n" +
                          $"        (e.g. IEndpointConventionBuilder.{member}), or settle it with `dotnet build`.");
    return 1;
}

foreach (var hit in hits.Distinct().Take(20)) Console.WriteLine($"FOUND {hit}");
return 0;

void Scan(string dll)
{
    using var stream = File.OpenRead(dll);
    using var pe = new PEReader(stream);
    if (!pe.HasMetadata) return;
    var md = pe.GetMetadataReader();
    string asm = Path.GetFileName(dll);
    var names = new SimpleNames(md);

    foreach (var th in md.TypeDefinitions)
    {
        var td = md.GetTypeDefinition(th);
        if (td.Attributes.HasFlag(System.Reflection.TypeAttributes.NestedPrivate)) continue;
        string name = StripArity(md.GetString(td.Name));
        string full = FullName(md, td);

        // 1. the whole query is a type name
        if (name == typeOnlyName && Matches(full, query)) hits.Add($"type {full}  [{asm}]");

        if (member.Length == 0) continue;

        // 2. Type.Member declared on the type itself
        if (name == memberTypeName && Matches(full, memberTypePrefix))
        {
            foreach (var mh in td.GetMethods())
                if (md.GetString(md.GetMethodDefinition(mh).Name) == member) { hits.Add($"method {full}.{member}()  [{asm}]"); break; }
            foreach (var ph in td.GetProperties())
                if (md.GetString(md.GetPropertyDefinition(ph).Name) == member) hits.Add($"property {full}.{member}  [{asm}]");
            foreach (var fh in td.GetFields())
                if (md.GetString(md.GetFieldDefinition(fh).Name) == member) hits.Add($"field {full}.{member}  [{asm}]");
            foreach (var eh in td.GetEvents())
                if (md.GetString(md.GetEventDefinition(eh).Name) == member) hits.Add($"event {full}.{member}  [{asm}]");
            foreach (var nh in td.GetNestedTypes())
                if (StripArity(md.GetString(md.GetTypeDefinition(nh).Name)) == member) hits.Add($"type {full}.{member}  [{asm}]");
        }

        // 3. extension method on that type, declared in some static class (e.g. ComplexPropertyBuilder.ToJson)
        bool isStaticClass = td.Attributes.HasFlag(System.Reflection.TypeAttributes.Abstract | System.Reflection.TypeAttributes.Sealed);
        if (!isStaticClass) continue;
        foreach (var mh in td.GetMethods())
        {
            var m = md.GetMethodDefinition(mh);
            if (md.GetString(m.Name) != member || !m.Attributes.HasFlag(System.Reflection.MethodAttributes.Static)) continue;
            var sig = m.DecodeSignature(names, null);
            if (sig.ParameterTypes.Length == 0) continue;
            string receiver = sig.ParameterTypes[0];
            if (receiver == memberTypeName)
            {
                hits.Add($"extension method {full}.{member}(this {memberTypeName} ...)  [{asm}]");
                break;
            }
            // Generic receiver: M<TBuilder>(this TBuilder b) where TBuilder : IEndpointConventionBuilder
            if (receiver.StartsWith("!!") && int.TryParse(receiver[2..], out int gp))
            {
                var gps = m.GetGenericParameters();
                if (gp < gps.Count && md.GetGenericParameter(gps[gp]).GetConstraints()
                        .Select(ch => ConstraintName(md, names, md.GetGenericParameterConstraint(ch).Type))
                        .Contains(memberTypeName))
                {
                    hits.Add($"extension method {full}.{member}<T>(this T ...) where T : {memberTypeName}  [{asm}]");
                    break;
                }
            }
        }
    }
}

static string ConstraintName(MetadataReader md, SimpleNames names, EntityHandle h) => h.Kind switch
{
    HandleKind.TypeDefinition => StripArity(md.GetString(md.GetTypeDefinition((TypeDefinitionHandle)h).Name)),
    HandleKind.TypeReference => StripArity(md.GetString(md.GetTypeReference((TypeReferenceHandle)h).Name)),
    HandleKind.TypeSpecification => md.GetTypeSpecification((TypeSpecificationHandle)h).DecodeSignature(names, null),
    _ => "",
};

static bool Matches(string fullName, string suffix) =>
    fullName == suffix || fullName.EndsWith("." + suffix, StringComparison.Ordinal);

static string FullName(MetadataReader md, TypeDefinition td)
{
    string name = StripArity(md.GetString(td.Name));
    if (td.IsNested) return FullName(md, md.GetTypeDefinition(td.GetDeclaringType())) + "." + name;
    string ns = md.GetString(td.Namespace);
    return ns.Length > 0 ? $"{ns}.{name}" : name;
}

static string StripArity(string n) => Regex.Replace(n, "`\\d+$", "");

string? Option(string name)
{
    int i = Array.IndexOf(args, name);
    return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
}

static IEnumerable<string> FrameworkReferenceAssemblies(string tfm)
{
    string root = Path.GetDirectoryName(Path.GetDirectoryName(typeof(object).Assembly.Location)!)!; // .../shared/Microsoft.NETCore.App
    string dotnetRoot = Path.GetDirectoryName(Path.GetDirectoryName(root)!)!;
    string packs = Path.Combine(dotnetRoot, "packs");
    if (!Directory.Exists(packs)) yield break;
    foreach (var pack in Directory.EnumerateDirectories(packs, "*.Ref"))
    {
        // newest version of the pack that has the requested TFM
        var dir = Directory.EnumerateDirectories(pack)
            .Select(v => Path.Combine(v, "ref", tfm))
            .Where(Directory.Exists)
            .OrderByDescending(d => Version.TryParse(Path.GetFileName(Path.GetDirectoryName(Path.GetDirectoryName(d))!).Split('-')[0], out var v) ? v : new Version())
            .FirstOrDefault();
        if (dir is null) continue;
        foreach (var dll in Directory.EnumerateFiles(dir, "*.dll")) yield return dll;
    }
}

static IEnumerable<string> PackageAssemblies(string? project, string tfm)
{
    string packages = Environment.GetEnvironmentVariable("NUGET_PACKAGES")
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget", "packages");
    if (!Directory.Exists(packages)) yield break;

    if (project is not null)
    {
        // Exactly the packages (and versions) the project restored.
        string assets = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(project))!, "obj", "project.assets.json");
        if (!File.Exists(assets))
        {
            Console.Error.WriteLine($"warning: {assets} not found; run 'dotnet restore' first. Falling back to all cached packages.");
        }
        else
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(assets));
            foreach (var lib in doc.RootElement.GetProperty("libraries").EnumerateObject())
            {
                if (!lib.Value.TryGetProperty("path", out var path)) continue;
                string dir = Path.Combine(packages, path.GetString()!);
                foreach (var dll in BestLibDlls(dir, tfm)) yield return dll;
            }
            yield break;
        }
    }

    foreach (var id in Directory.EnumerateDirectories(packages))
        foreach (var ver in Directory.EnumerateDirectories(id))
            foreach (var dll in BestLibDlls(ver, tfm)) yield return dll;
}

static IEnumerable<string> BestLibDlls(string packageDir, string tfm)
{
    // Prefer ref/ over lib/, and the requested TFM over older compatible ones.
    string[] order = [tfm, "net9.0", "net8.0", "netstandard2.1", "netstandard2.0"];
    foreach (var kind in new[] { "ref", "lib" })
        foreach (var t in order)
        {
            string dir = Path.Combine(packageDir, kind, t);
            if (Directory.Exists(dir)) return Directory.EnumerateFiles(dir, "*.dll");
        }
    return [];
}

// Decodes signatures to simple (arity-free) type names: enough to match an extension method's receiver.
sealed class SimpleNames(MetadataReader md) : ISignatureTypeProvider<string, object?>
{
    static string Strip(string n) => Regex.Replace(n, "`\\d+$", "");
    public string GetTypeFromDefinition(MetadataReader r, TypeDefinitionHandle h, byte kind) => Strip(md.GetString(md.GetTypeDefinition(h).Name));
    public string GetTypeFromReference(MetadataReader r, TypeReferenceHandle h, byte kind) => Strip(md.GetString(md.GetTypeReference(h).Name));
    public string GetTypeFromSpecification(MetadataReader r, object? ctx, TypeSpecificationHandle h, byte kind) =>
        md.GetTypeSpecification(h).DecodeSignature(this, ctx);
    public string GetGenericInstantiation(string genericType, System.Collections.Immutable.ImmutableArray<string> typeArguments) => genericType;
    public string GetArrayType(string elementType, ArrayShape shape) => elementType + "[]";
    public string GetSZArrayType(string elementType) => elementType + "[]";
    public string GetByReferenceType(string elementType) => elementType;
    public string GetPointerType(string elementType) => elementType + "*";
    public string GetPinnedType(string elementType) => elementType;
    public string GetModifiedType(string modifier, string unmodifiedType, bool isRequired) => unmodifiedType;
    public string GetPrimitiveType(PrimitiveTypeCode typeCode) => typeCode.ToString();
    public string GetGenericMethodParameter(object? ctx, int index) => "!!" + index;
    public string GetGenericTypeParameter(object? ctx, int index) => "!" + index;
    public string GetFunctionPointerType(MethodSignature<string> signature) => "fnptr";
}
