---
name: net10-guardrails
description: >
  Use when doing any C#/.NET work in a repository that targets net10.0 (.NET 10 LTS) and you must decide
  whether an API, language feature, SDK command or package version is available on .NET 10, or when a
  build behaves differently on another machine. Covers: "does X exist in .NET 10", .NET 11 / C# 15 APIs
  leaking into a .NET 10 project, LangVersion, global.json SDK pinning, NuGet pruning (NU1510), NuGetAudit,
  .slnx, Microsoft.Testing.Platform in dotnet test, dnx, System.Linq.Async conflicts, and which skill in
  the net10 tree to use next.
  DO NOT USE FOR: projects that already target net11.0 or later, or .NET Framework projects.
---

# .NET 10 guardrails

The team stays on **.NET 10 LTS** (`net10.0`, C# 14, SDK 10.0.1xx). Coding agents now know .NET 11 and
C# 15 from previews and the November 2026 release, and also carry plenty of .NET 6-9 habits. This skill
keeps code inside the .NET 10 fence and points to the right specialist skill.

## Check first (once per repository)

1. **Target**: every project has `<TargetFramework>net10.0</TargetFramework>` (or a `net10.0` entry in
   `TargetFrameworks`). Never change it to make something compile.
2. **Framework-versioned packages stay on 10.0.x**: `Microsoft.AspNetCore.*`, `Microsoft.EntityFrameworkCore.*`
   and the `Microsoft.Extensions.*` packages that ship with them. Other packages may pull **out-of-band** BCL
   packages at 11.x transitively (OpenTelemetry 1.21 → `System.Diagnostics.DiagnosticSource` 11.0.0): that is
   supported when the package has a `lib/net10.0` folder. Do not downgrade the library because of it.
3. **LangVersion**: absent or `14.0`. `latest`/`default`/`latestMajor`/`preview` follow the installed SDK, so
   a machine with the .NET 11 SDK compiles the same project as C# 15. Flag it; don't silently keep it.
4. **SDK pin**: a `global.json` keeps every machine on the 10.0 band:
   ```json
   { "sdk": { "version": "10.0.100", "rollForward": "latestFeature" } }
   ```
   Without it, a machine that has the .NET 11 SDK builds with SDK 11 (different analyzers, NuGet and CLI behavior).
5. Run `dotnet --version` in the repository: it must print `10.0.x`.

## Does this API exist on .NET 10? Ask the assemblies, not memory

```bash
dotnet run <this-skill>/scripts/api-exists.cs -- Queryable.FullJoin --project src/Api/Api.csproj
# NOT FOUND for net10.0: Queryable.FullJoin            (exit 1)
dotnet run <this-skill>/scripts/api-exists.cs -- IEndpointConventionBuilder.DisableValidation --project src/Api/Api.csproj
# FOUND extension method ...ValidationEndpointConventionBuilderExtensions.DisableValidation<T>(this T ...) (exit 0)
```

- Reads the installed reference packs and the project's restored NuGet packages (run `dotnet restore` first).
  Takes about 2 seconds; much faster than grepping XML docs or decompiling the SDK.
- Query forms: `Type`, `Type.Member`, `Namespace.Type.Member`. Extension methods match on their declared
  receiver; for builders query the interface (`IEndpointConventionBuilder.X`, `IServiceCollection.X`).
- If it says NOT FOUND, use the .NET 10 alternative below or in the area skill. If in doubt, `dotnet build`.

## Where to go next (skills in this tree)

| Task | Skill |
|---|---|
| C# features, closed sets of cases, LangVersion | `csharp-14` |
| Minimal APIs, validation, OpenAPI, SSE, auth | `aspnetcore-10`, then `dotnet-webapi` |
| EF Core queries, bulk updates, filters, JSON columns | `efcore-10`, then `optimizing-ef-core-queries` |
| One-file C# apps (`dotnet run app.cs`) | `csharp-scripts` |
| Run / filter tests, VSTest vs MTP | `run-tests`, `platform-detection`, `filter-syntax` |
| Write or improve tests | `code-testing`, `writing-mstest-tests`, `test-anti-patterns`, `testcontainers-integration-tests` |
| Build failures, MSBuild, Directory.Build.props, CPM | `msbuild`, `directory-build-organization`, `convert-to-cpm` |
| Performance, traces, dumps, benchmarks | `analyzing-dotnet-performance`, `dotnet-trace-collect`, `dump-collect`, `microbenchmarking` |
| Upgrading to .NET 10 | `migrate-dotnet9-to-dotnet10` (from 8: `migrate-dotnet8-to-dotnet9` first) |
| Breaking-change lookup for any version | `dotnet-breaking-changes` |
| Official docs lookup (Microsoft Learn MCP) | `microsoft-docs`, `microsoft-code-reference` |

## .NET 10 SDK facts agents get wrong

- `dotnet new sln` creates **`.slnx`**; use `--format sln` only if a tool needs the old format.
- **Package pruning** is on for net10.0: a direct reference to a framework-provided package (for example
  `System.Text.Json`) gives **NU1510**. Remove the reference; don't suppress the warning.
- **NuGetAudit** checks transitive packages by default (`NuGetAuditMode=all`); with `TreatWarningsAsErrors`
  a vulnerable transitive package fails restore. Fix the package, or `<WarningsNotAsErrors>NU1901;NU1902;NU1903;NU1904</WarningsNotAsErrors>`.
- A versionless `PackageReference` outside Central Package Management is error **NU1015**.
- **`System.Linq.AsyncEnumerable` is in the BCL**: the `System.Linq.Async` package now causes ambiguous calls. Remove it.
- **`dotnet test` on Microsoft.Testing.Platform** is opt-in via `global.json` `{ "test": { "runner": "Microsoft.Testing.Platform" } }`
  (MTP 1.7+); then use `dotnet test --project X.csproj` / `--solution X.slnx`. Migration: `migrate-vstest-to-mtp`.
- **`dnx <package>`** (= `dotnet tool exec`) runs a tool without installing it; in CI prefer a local tool manifest + `dotnet tool restore`.
- **File-based apps on 10.0.1xx**: `#:package`, `#:project`, `#:property`, `#:sdk` only. `#:include`/`#:exclude`
  need SDK 10.0.300+, `#:ref` needs .NET 11, and a double quote in a directive is a build error.
- `--cli-schema` on any `dotnet` command prints its options as JSON: use it instead of guessing flags.

## Guards: .NET 11 library APIs that do not exist on net10.0

| .NET 11 | .NET 10 instead |
|---|---|
| `Process.RunAndCaptureTextAsync`, `Process.RunAsync`, `process.ReadAllTextAsync` | `RedirectStandardOutput/Error` + `ReadToEndAsync` (both streams concurrently) + `WaitForExitAsync` |
| `JsonNamingPolicy.PascalCase`, `[JsonNamingPolicy]` on a type | `PropertyNamingPolicy = null` (C# names as-is) |
| `options.GetTypeInfo<T>()` | `(JsonTypeInfo<T>)options.GetTypeInfo(typeof(T))` |
| `JsonSerializer.SerializeAsyncEnumerable(..., topLevelValues: true)` (JSON Lines) | loop `SerializeAsync(item)` + write `'\n'` |
| `FullJoin`, selector-less `Join`/`LeftJoin`/`RightJoin` | `LeftJoin(..., (o, i) => ...)` + `Concat` of unmatched rows (see `efcore-10`) |
| `ZstandardStream`, `ZstandardEncoder` | `BrotliStream` / `GZipStream` |
| `GZipEncoder`/`DeflateEncoder`, `ReadOnlyMemoryStream`, `StringStream` | the `*Stream` classes over a `MemoryStream` |
| `X25519DiffieHellman`, HPKE, `CompositeMLKem`, unpadded `Aes.EncryptKeyWrap` | `ECDiffieHellman`, `MLKem` / `MLDsa` (check `IsSupported`), `Aes.EncryptKeyWrapPadded` |
| `Dns.ResolveSrv/ResolveMx/ResolveTxt` | `Dns.GetHostAddressesAsync` (A/AAAA) or a DNS client package |
| `Decimal32/64/128`, `Random.NextInteger<T>()` | `decimal`, `Random.Shared.Next(...)` |
| `AsyncValidationAttribute`, `Validator.ValidateObjectAsync` | sync validation + explicit async checks (see `aspnetcore-10`) |
| `OptionsBuilder<T>.Validate<TValidator>()`, `IAsyncValidateOptions<T>` | `services.AddSingleton<IValidateOptions<T>, V>()` + `.ValidateOnStart()` |
| C# 15 unions/`closed`/`with(...)`/labeled `break` | see `csharp-14` |

Each guard in this tree is a compile test: `tests/guards/*.cs` must fail on net10.0 with the stated error.
Full lists (SDK, NuGet, runtime breaking changes with fixes, ~60 .NET 11-only APIs):
[references/dotnet-10-sdk-and-libraries.md](references/dotnet-10-sdk-and-libraries.md).

## Red flags: stop and re-check the target

- You are about to edit `TargetFramework`, `LangVersion` or `global.json` to make code compile.
- You are adding a direct reference to `Microsoft.AspNetCore.*` / `Microsoft.EntityFrameworkCore.*` at 11.x, or any preview package.
- The fix for "method not found" is a hand-written polyfill (`UnionAttribute`, `FullJoin`, a YAML endpoint):
  check `api-exists.cs` and the area skill first; .NET 10 often has its own way.
