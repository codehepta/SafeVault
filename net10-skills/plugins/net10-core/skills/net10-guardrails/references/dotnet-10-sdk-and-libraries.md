# .NET 10 SDK, NuGet and libraries reference (loaded on demand by net10-guardrails)

Distilled from Microsoft's docs (dotnet/docs, November 2026):
- What's new in .NET 10: https://learn.microsoft.com/dotnet/core/whats-new/dotnet-10/overview (SDK, libraries, runtime pages)
- Breaking changes in .NET 10: https://learn.microsoft.com/dotnet/core/compatibility/10
- File-based apps: https://learn.microsoft.com/dotnet/core/sdk/file-based-apps
- What's new in .NET 11 (for the guards): https://learn.microsoft.com/dotnet/core/whats-new/dotnet-11/overview

"(verified)" = checked on SDK 10.0.115 / runtime 10.0.15 in this tree. "UNVERIFIED" = API name from memory, not
stated in the docs: confirm with `scripts/api-exists.cs` before use.

## 0. Version anchors

- .NET 10 is an LTS release with 3 years of support. C# 14 ships with it.
- C# 15 is the default only for `net11.0`. On `net10.0`, the default language version is C# 14.
- SDK feature bands matter. Some file-based-app directives need **10.0.300+**, so they do not work on 10.0.1xx.
- Servicing releases that change behavior inside the 10.0.1xx band:
  - SDK **10.0.115**: VSTest artifacts directory, template signature checks.
  - Runtime **10.0.13**: named mutexes default to user scope. See section 4, items G1-G3.
- Doc caveat: the .NET 10 snippet project targets `net11.0`. Code samples on the .NET 10 page can therefore compile against .NET 11 APIs (see the Base64 note in section 2).

---

## 1. SDK and CLI facts (.NET 10)

### 1.1 File-based apps

- **Run** (all three work in 10.0.100+):
  - `dotnet run app.cs`
  - `dotnet run --file app.cs`
  - `dotnet app.cs`
- **Project-file trap**: if a `.csproj` is in the current directory, `dotnet run app.cs` *without* `--file` runs that project and passes `app.cs` as an argument.
- **App arguments** go after `--`: `dotnet run app.cs -- a b`.
- **Other commands**: `dotnet build|clean|restore|publish|pack app.cs`.
  - Build output goes to `<temp>/dotnet/runfile/<app>-<sha>/bin/<cfg>/`.
  - Publish output goes to `artifacts/` next to the file.
- **Native AOT is the default for publish.** Opt out with `#:property PublishAot=false`.
- **`PackAsTool=true` is the default.** Opt out with `#:property PackAsTool=false`.
- **Convert to a project**: `dotnet project convert app.cs [--dry-run] [--force] [-o <dir>]`.
  - It creates a directory named after the file, generates the `.csproj`, translates `#:` directives, and leaves the original file untouched.

**Directives available on 10.0.1xx.** Put them at the top of the file, after an optional shebang.

```csharp
#:package Serilog@3.1.1          // version required unless CPM; "@*" = latest
#:project ../ClassLib/ClassLib.csproj
#:property PublishAot=false      // Name=Value, no quotes
#:property LogLevel=$([MSBuild]::ValueOrDefault('$(LOG_LEVEL)', 'Information'))  //
#:sdk Microsoft.NET.Sdk.Web      // also Aspire.AppHost.Sdk@13.0.2
```

**Not available on 10.0.1xx:**

| Directive or feature | Available from |
| --- | --- |
| `#:include` | SDK 10.0.300 / .NET 11 |
| `#:include x.dll` | .NET 11 only |
| `#:exclude` | SDK 10.0.300+ |
| `#:ref` | .NET 11 |
| Quoted values (`#:property X="a b"`) | .NET 11 |
| `Name=Value` item metadata (`Aliases=`) | .NET 11 |

- **Double quotes are a build error in 10.0 GA.** Any `"` in a `#:` directive fails with `Directives currently cannot contain double quotes (").`.
  - Fix: move the value into `Directory.Build.props`, or run `dotnet project convert`.
- **Shebang**: put `#!/usr/bin/env -S dotnet --` (or `#!/usr/bin/env dotnet`) on line 1 and `chmod +x` the file.
  - Use LF line endings and no BOM.
  - Extensionless files work.
- **Runtime paths**: the app file and directory paths are available through `AppContext.GetData`. The docs don't name the keys. My memory says `"EntryPointFilePath"` and `"EntryPointFileDirectoryPath"` (**UNVERIFIED**).
- **Implicit build files apply**: `Directory.Build.props`/`.targets`, `Directory.Packages.props`, `nuget.config` and `global.json`. Don't put scripts inside a project's directory cone.
- **Concurrent runs can collide on build output.** Run `dotnet build app.cs` first, then `dotnet run app.cs --no-build`.
- **Version not stated, check `--help` on your 1xx SDK:** `dotnet run -` (stdin, 188-202), `dotnet clean file-based-apps [--days]`, `<app>.run.json` launch profiles, `dotnet user-secrets ... --file`, `dotnet package add ... --file`.
- **.NET 11 only:** `dotnet reference add --file`, `dotnet format app.cs`, and AOT build-output reuse.

### 1.2 Tools: `dotnet tool exec` and `dnx`

- `dotnet tool exec <pkg>[@<ver>] [--source ...] [--] <args>` needs 10.0.100+.
  - It prompts before downloading.
  - A nearby `.config/dotnet-tools.json` pins the version.
  - `dnx <tool> <args>` is a script that forwards to the CLI. `dotnet dnx` is a hidden alias.
  - `-y|--yes` exists on SDK 10.0.115 (verified with `dotnet dnx --help`; the docs list it under .NET 11). .NET 11 also removed the extra approval prompt.
  - In CI, a local tool manifest plus `dotnet tool restore` pins versions; `dnx --yes` also works on 10.0.115.
- `dnx.ps1` was removed at GA. Use `dnx.cmd`.
- From SDK **10.0.302 / 10.0.400** (not 1xx), `dnx` ignores `global.json`. Use `dotnet dnx` to respect it.
- **RID-specific tool packages.** With `RuntimeIdentifiers` set, `dotnet pack` makes one package per RID. Add `any` to get a framework-dependent fallback.
  - Opt out with `<CreateRidSpecificToolPackages>false</CreateRidSpecificToolPackages><UseAppHost>false</UseAppHost>`, or pick a subset with `ToolPackageRuntimeIdentifiers`.
- `dotnet tool install --local` now creates a manifest if none exists. Pass `--create-manifest-if-needed=false` for the old behavior.

### 1.3 CLI ergonomics

- **Noun-first aliases** are preferred, and the old forms still work:
  - `dotnet package add|list|remove`
  - `dotnet reference add|list|remove`
  - `dotnet package update` is not in the .NET 10 table. Verify it on your SDK.
- `--cli-schema` works on every command and prints JSON, for example `dotnet clean --cli-schema`.
- `--interactive` defaults to true in interactive terminals and false in CI or when output is redirected. Disable it with `--interactive false`.
- **Shell completions**: `dotnet completions script [bash|fish|nushell|powershell|zsh]`. For PowerShell, add `dotnet completions script pwsh | Out-String | Invoke-Expression` to `$PROFILE`.
- **Output moved to stderr**: first-run messages and `dotnet watch` logs. Use PowerShell 7.2 or later.
- **`.slnx` is the default** for `dotnet new sln`. Use `dotnet new sln --format sln` for the old format.
- `dotnet package list` now runs a restore first. Use `--no-restore` to skip it.
- **New `global.json` keys** in the .NET 10 SDK: `sdk.paths` (including `$host$`), `sdk.errorMessage` and `test.runner`.
- **MSBuild tasks built for .NET** can run in VS and msbuild.exe. Use `<UsingTask ... Runtime="NET" TaskFactory="TaskHostFactory" />`.
- **TFM `DefineConstants` aren't computed at evaluation time any more**. Use this instead:
  `Condition="$([MSBuild]::IsTargetFrameworkCompatible('$(TargetFramework)', 'net9.0'))"`

### 1.4 `dotnet test` with Microsoft.Testing.Platform (MTP)

Exact `global.json`:

```json
{
    "test": {
        "runner": "Microsoft.Testing.Platform"
    }
}
```

- VSTest stays the default. MTP mode needs MTP **1.7 or later**.
- In MTP mode you don't need `TestingPlatformDotnetTestSupport` or the extra `--`.
  - `dotnet test X.sln` becomes `dotnet test --solution X.sln`.
  - `dotnet test X.csproj` becomes `--project X.csproj`.
  - `dotnet test X.dll` becomes `--test-modules X.dll`.
- Running MTP under VSTest mode is now legacy, and MTP v2 removes it on the .NET 10 SDK.
- **.NET 11 only:**
  - `DOTNET_TEST_RUNNER` env var
  - `--no-dependencies`, `--ucr`, `--timeout`, `--maximum-failed-tests` (as run-level options), `--results-directory-layout`, `--artifacts-path` in MTP mode
  - traversal `dirs.proj`
  - `dotnet new xunit --xunit-version v3` and `dotnet new nunit --test-runner`

- Code coverage: `EnableDynamicNativeInstrumentation` now defaults to false. Re-enable it in runsettings, or set `VSTEST_DISABLE_DYNAMICNATIVE_CODECOVERAGE_DEFAULT_SETTING=1`.
- Microsoft skill already covers MTP enablement.

### 1.5 NuGet

- **Package pruning** is on by default for TFM >= net10.0. Turn it off with `<RestoreEnablePackagePruning>false</RestoreEnablePackagePruning>`.
  - **NU1510** warns about unneeded direct references, for example `System.Text.Json` on net10.0.
  - Fix: remove the reference, or add `Condition="!$([MSBuild]::IsTargetFrameworkCompatible('$(TargetFramework)', 'net10.0'))"`.
  - Direct prunable references get `PrivateAssets=all`/`IncludeAssets=none` and are left out of the `.nuspec`.
- **deps.json**: packages with no runtime assets are dropped. Restore the old behavior with `<TrimDepsJsonLibrariesWithoutAssets>false</TrimDepsJsonLibrariesWithoutAssets>`.
- **NuGetAudit**: for net10+, `NuGetAuditMode` defaults to **`all`** (transitive). Combined with `TreatWarningsAsErrors`, this can fail restore. Options:
  - `<WarningsNotAsErrors>NU1901;NU1902;NU1903;NU1904;$(WarningsNotAsErrors)</WarningsNotAsErrors>`
  - `<NuGetAuditSuppress Include="<advisory-url>" />`
  - `<NuGetAuditMode>direct</NuGetAuditMode>`
  - `dotnet nuget why`
- **NU1015** is an *error* for a `PackageReference` without `Version` when you don't use Central Package Management. Workarounds: `Version="0.0.0"` (gives NU1603), or `SdkAnalysisLevel` <= 9.0.300.
- **HTTP feeds**: in `dotnet package list|search` they are now errors. Add `<add key="allowInsecureConnections" value="true" />`.
  - An HTTP `auditSource` raises NU1302 only from **10.0.400**.
- **NU3043**: a SHA-1 fingerprint in `dotnet nuget sign` is an error.
- **Invalid package IDs** are errors. Escape hatch: `NUGET_DISABLE_PACKAGEID_VALIDATION=true`.
- `NUGET_ENABLE_ENHANCED_HTTP_RETRY` is ignored.
- `dotnet nuget add source --min-publish-age-hours` is **.NET 11 only**.

### 1.6 Containers

- Console apps can run `dotnet publish /t:PublishContainer` **without** `<EnableSdkContainerSupport>`.
- Use `<ContainerImageFormat>` set to `Docker` or `OCI` to force the image format.
- **Default tags are Ubuntu 24.04 "noble"**, for example `mcr.microsoft.com/dotnet/sdk:10.0` = `:10.0-noble`. **No Debian images ship for .NET 10**.
- **.NET 11 only:**
  - Podman multi-arch builds
  - `wslc`/`container` local runtime preference
  - `SOURCE_DATE_EPOCH` reproducible digests
  - `ContainerPushNoCache`

### 1.7 Other SDK defaults

- **Workloads** use "workload sets" mode. Revert with `dotnet workload config --update-mode manifests`.
- **Custom culture resources** are opt-in: `EnableCustomCulture=true`, `CustomCultureExcludeDirectories`.
- `ToolCommandName` is set only when `PackAsTool=true`.
- `project.json` is ignored by restore.
- `MSBUILDCUSTOMBUILDEVENTWARNING` is ignored. Use `Extended*EventArgs` instead.

---

## 2. Libraries and runtime facts (.NET 10)

### System.Text.Json

```csharp
var opts = new JsonSerializerOptions { AllowDuplicateProperties = false };
var doc  = JsonDocument.Parse(json, new JsonDocumentOptions { AllowDuplicateProperties = false }); // :300-301
JsonSerializer.Deserialize<T>(json, JsonSerializerOptions.Strict);           // :310-317
var p = await JsonSerializer.DeserializeAsync<Person>(pipe.Reader);
await foreach (var c in JsonSerializer.DeserializeAsyncEnumerable<Chunk>(pipe.Reader)) { } // PipeReaderChunks.cs:34
[JsonSourceGenerationOptions(ReferenceHandler = JsonKnownReferenceHandler.Preserve)]
```

- A duplicate property makes `MyRecord`, `JsonObject`, `Dictionary<,>` and `JsonDocument` deserialization throw `JsonException`.
- `JsonSerializerOptions.Strict` combines:
  - `JsonUnmappedMemberHandling.Disallow`
  - `AllowDuplicateProperties = false`
  - case-sensitive binding
  - `RespectNullableAnnotations = true`
  - `RespectRequiredConstructorParameters = true`

  It can read anything that `JsonSerializerOptions.Default` writes.

### Cryptography

```csharp
X509Certificate2Collection c = store.Certificates.FindByThumbprint(HashAlgorithmName.SHA256, thumbprint);
PemFields f = PemEncoding.FindUtf8(fileBytes);
cert.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, pwd);
using MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
string spki = kem.ExportSubjectPublicKeyInfoPem;
using MLDsa key = MLDsa.ImportFromPem(pem); bool ok = key.VerifyData(data, sig);
byte[] sig2 = signingKey.SignData(data);
signingKey.SignPreHash(SHA3_256.HashData(data), "2.16.840.1.101.3.4.2.8");
signingKey.SignMu(externalMu); verifyingKey.VerifyMu(mu, sig);
using var ck = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa65WithRSA4096Pss);
aes.SetKey(kek); int n = aes.DecryptKeyWrapPadded(encryptedKey, dek); // AES-KWP RFC 5649,
byte[] dk = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, 32); // SYSLIB0060 replacement
```

- PQC needs OpenSSL 3.5+ or Windows CNG with PQC. Every type has a static `IsSupported`.
- The docs mark `MLDsa`, `SlhDsa` and `CompositeMLDsa` `[Experimental]` (**SYSLIB5006**) and some `MLKem` methods too. With the 10.0.15 reference pack, `MLKem.IsSupported` and `MLDsa.IsSupported` compile without SYSLIB5006 (verified): let the compiler tell you which members still need the suppression.
- Member names use `PrivateKey`, not `SecretKey`: `ExportMLDsaPrivateKey`, `PrivateKeySizeInBytes`.
- `CompositeMLDsa` implements draft-08. Draft-07 keys and signatures are incompatible.
- `CoseKey` wraps RSA, ECDsa or MLDsa. `CoseSigner.Key` is now `AsymmetricAlgorithm?`.

### Strings and globalization

```csharp
var cmp = StringComparer.Create(CultureInfo.CurrentCulture, CompareOptions.NumericOrdering);
new[] { "Windows 8", "Windows 10" }.Order(cmp);  // "2" < "10"; "02" == "2"
```

- `NumericOrdering` is invalid for `IndexOf`, `LastIndexOf`, `StartsWith`, `EndsWith`, `IsPrefix` and `IsSuffix`.
- `ISOWeek` gains `GetWeekOfYear(DateOnly)`, `GetYear(DateOnly)` and `ToDateOnly(int, int, DayOfWeek)`.
- `TimeSpan.FromMilliseconds(long)` has a new single-argument overload, which also works in expression trees.
- Span normalization: `GetNormalizedLength`, `IsNormalized(ReadOnlySpan<char>, …)` and `TryNormalize(ReadOnlySpan<char>, Span<char>, out int, …)`.
- UTF-8 hex: `Convert.FromHexString(ReadOnlySpan<byte>)`, `Convert.TryToHexString(ReadOnlySpan<byte>, Span<byte>, out int)` and `TryToHexStringLower`.
- **Doc conflict:**  uses `Base64.DecodeFromUtf8(span)` returning `byte[]` (and `Base64.DecodeFromChars`).  lists `Base64.DecodeFromChars`/`DecodeFromUtf8`/`EncodeToString`/etc. as **new in .NET 11**. On net10.0, use `Convert.FromBase64String`/`Convert.TryFromBase64Chars`, or the `OperationStatus Base64.DecodeFromUtf8(ReadOnlySpan<byte>, Span<byte>, out int, out int)` overload (that overload's existence is **UNVERIFIED** API memory).

### Collections and LINQ

```csharp
if (!od.TryAdd(key, 1, out int i)) od.SetAt(i, od.GetAt(i).Value + 1); // OrderedDictionary<TKey,TValue>,
var q = students.LeftJoin(departments, s => s.DepartmentID, d => d.ID,
                          (s, d) => new { s.FirstName, Dept = d.Name ?? "[NONE]" });
var doubled = e.Select(async (int i, CancellationToken ct) => i * 2); // in-box AsyncEnumerable; was e.SelectAwait(...)
```

- `System.Linq.AsyncEnumerable` is in the box in .NET 10. It replaces the community `System.Linq.Async` package, and `SelectAwait` becomes `Select` with an async lambda.
- In .NET 10, `LeftJoin` and `RightJoin` **take a result selector**. The tuple-returning overloads without a selector, and `FullJoin`, are .NET 11 (see section 5).

### ZIP, WebSocket, TLS and Process

- **Async ZIP**:
  - `ZipArchive.CreateAsync(stream, mode, leaveOpen, entryNameEncoding, ct)`
  - `ZipArchiveEntry.OpenAsync(ct)`
  - `ZipFile.CreateFromDirectoryAsync`, `ZipFile.ExtractToDirectoryAsync`, `ZipFile.OpenAsync`, `ZipFile.OpenReadAsync(path, ct)`
  - `entry.ExtractToFileAsync`, `archive.ExtractToDirectoryAsync`, `archive.CreateEntryFromFileAsync`
- **`WebSocketStream`**:
  - `WebSocketStream.Create(ws, WebSocketMessageType.Text, ownsWebSocket: true)`
  - `WebSocketStream.Create(ws, WebSocketMessageType.Binary, closeTimeout: TimeSpan.FromSeconds)` (WebSocketStreamBinary.cs:8-11)
  - `WebSocketStream.CreateReadableMessageStream(ws, WebSocketMessageType.Text)` (WebSocketStreamRead.cs:6)
  - `WebSocketStream.CreateWritableMessageStream(ws, WebSocketMessageType.Binary)` (WebSocketStreamWrite.cs:10)
  - `Dispose` performs the close handshake.
- **TLS 1.3 on macOS (client side) is opt-in**: `AppContext.SetSwitch("System.Net.Security.UseNetworkFramework", true)` or `DOTNET_SYSTEM_NET_SECURITY_USENETWORKFRAMEWORK=1`.
- **Process**: `new ProcessStartInfo { ..., CreateNewProcessGroup = true }` works on Windows only.
  - .NET 10 has **no** run-and-capture helpers. Read both pipes concurrently:

```csharp
var psi = new ProcessStartInfo("git") { RedirectStandardOutput = true, RedirectStandardError = true };
psi.ArgumentList.Add("status"); psi.ArgumentList.Add("--porcelain");
using var p = Process.Start(psi)!;
Task<string> outT = p.StandardOutput.ReadToEndAsync(ct), errT = p.StandardError.ReadToEndAsync(ct);
await p.WaitForExitAsync(ct);
string stdout = await outT, stderr = await errT; int code = p.ExitCode;   // pre-.NET-11 APIs (UNVERIFIED: API memory, standard since .NET 7)
```

### Diagnostics, options, threading and misc

- **Telemetry schema URLs**:
  - `ActivitySourceOptions` with `TelemetrySchemaUrl`
  - `new ActivitySource(ActivitySourceOptions)`
  - `ActivitySource.TelemetrySchemaUrl`, `Meter.TelemetrySchemaUrl`

- **Rate-limited out-of-process sampling**: `[AS]*/-ParentRateLimitingSampler`.
- **Legacy trace propagator**: `DistributedContextPropagator.CreatePreW3CPropagator`.
- **AOT-safe `ValidationContext`**: `new ValidationContext(obj, displayName, serviceProvider, items)`.
- **Named mutexes**: `Mutex` constructors that take `NamedWaitHandleOptions` are new in .NET 10.
- **Tensors**: `System.Numerics.Tensors` is stable, but it is still a NuGet package.
- **Signals**: `PosixSignalRegistration.Create(PosixSignal.SIGTERM, _ => Environment.Exit)`.
- **Runtime**: no API changes. There are JIT and stack-allocation gains, AVX10.2 (off by default), and Arm64 write barriers with 8-20% shorter GC pauses.
- **C# 14 (default for net10.0)**:
  - `field` keyword
  - `extension(T x) { ... }` blocks: properties and static members, but **not indexers**
  - `x?.P = v`
  - `nameof(List<>)`
  - lambda parameter modifiers
  - partial constructors and events
  - user-defined `+=` and `++`

---

## 3. LEGACY → .NET 10

| Legacy (.NET 6–9 era) | .NET 10 |
| --- | --- |
| `dotnet add package X` / `dotnet add reference P` / `dotnet list package` | `dotnet package add X` / `dotnet reference add P` / `dotnet package list` |
| `.sln` from `dotnet new sln` | `.slnx` is the default; `--format sln` if needed |
| `dotnet tool install -g foo` for a one-off | `dnx foo` / `dotnet tool exec foo@1.2.3` |
| A throwaway csproj + Program.cs | `app.cs` with `#:package`/`#:sdk`, then `dotnet run app.cs` |
| `TestingPlatformDotnetTestSupport=true` + `dotnet test -- --report-trx` | `global.json` `"test":{"runner":"Microsoft.Testing.Platform"}` + `dotnet test --report-trx` |
| `dotnet test X.sln` (MTP mode) | `dotnet test --solution X.sln` (`--project`, `--test-modules`) |
| `<EnableSdkContainerSupport>` for console apps | Not needed with `/t:PublishContainer` |
| `FROM ...:9.0-bookworm-slim` (Debian) | `FROM mcr.microsoft.com/dotnet/runtime:10.0` (Ubuntu noble); no Debian images |
| `<PackageReference Include="System.Text.Json" …>` on net10.0 | Remove it (NU1510) |
| `System.Linq.Async` package; `SelectAwait` | In-box `System.Linq.AsyncEnumerable`; `Select(async (x, ct) => …)` |
| `Condition="$(DefineConstants.Contains('NET9_0_OR_GREATER'))"` | `$([MSBuild]::IsTargetFrameworkCompatible('$(TargetFramework)','net9.0'))` |
| `GroupJoin` + `SelectMany` + `DefaultIfEmpty` left join | `outer.LeftJoin(inner, ok, ik, (o, i) => …)` / `RightJoin` |
| `new Rfc2898DeriveBytes(...)` (SYSLIB0060) | `Rfc2898DeriveBytes.Pbkdf2(pwd, salt, iter, HashAlgorithmName.SHA256, len)` |
| `new X509Certificate2(bytes or path)` (SYSLIB0057, .NET 9) | `X509CertificateLoader.LoadCertificate(...)` / `LoadPkcs12FromFile(...)` (loader names **UNVERIFIED** here) |
| `Find(X509FindType.FindByThumbprint, sha1Hex, false)` | `FindByThumbprint(HashAlgorithmName.SHA256, hex)` |
| `Encoding.ASCII.GetString` + `PemEncoding.Find` | `PemEncoding.FindUtf8(bytes)` |
| `SslStream.CipherAlgorithm/HashAlgorithm/KeyExchangeAlgorithm…` (SYSLIB0058) | `SslStream.NegotiatedCipherSuite` |
| `SystemEvents.EventsThreadShutdown` (SYSLIB0059) | `AppDomain.ProcessExit` |
| `Queryable.MaxBy/MinBy(…, IComparer<TSource>)` (SYSLIB0061) | Overloads that take `IComparer<TKey>` |
| `XsltSettings.EnableScript` (SYSLIB0062) | Remove it |
| Relying on the runtime SIGTERM handler raising `ProcessExit` | Generic Host (`UseConsoleLifetime`) or `PosixSignalRegistration.Create(PosixSignal.SIGTERM, …)` |
| Regex-based "natural sort" comparer | `StringComparer.Create(culture, CompareOptions.NumericOrdering)` |
| Hand-written duplicate-key or unknown-member JSON checks | `AllowDuplicateProperties = false` / `JsonSerializerOptions.Strict` |
| `pipeReader.AsStream` → `DeserializeAsync` | `JsonSerializer.DeserializeAsync<T>(pipeReader)` |
| Manual WebSocket receive loops and framing | `WebSocketStream.Create` / `CreateReadableMessageStream` |
| `Task.Run( => ZipFile.ExtractToDirectory(...))` | `await ZipFile.ExtractToDirectoryAsync(...)` |
| `CLR_OPENSSL_VERSION_OVERRIDE` / `CLR_ICU_VERSION_OVERRIDE` | `DOTNET_OPENSSL_VERSION_OVERRIDE` / `DOTNET_ICU_VERSION_OVERRIDE` |
| `new RSAOpenSsl` / `ECDsaOpenSsl` / `ECDiffieHellmanOpenSsl` / `DSAOpenSsl` on macOS | `RSA.Create` / `ECDsa.Create` / … (no macOS equivalent for `AesCcm`) |
| `new X500DistinguishedName("…", ForceUTF8Encoding)` | `X500DistinguishedNameBuilder` + `Add(oid, value, UniversalTagNumber.UTF8String)` |
| `ImportMLDsaSecretKey` / `SecretKeySizeInBytes` (preview names) | `ImportMLDsaPrivateKey` / `PrivateKeySizeInBytes` |
| Explicit backing field just for a setter guard | `set => field = value ?? throw …;` |
| `if (c is not null) c.Order = Get;` | `c?.Order = Get;` (RHS evaluated only when c isn't null) |
| `nameof(List<int>)` to get "List" | `nameof(List<>)` |
| `array.Contains(x)` inside an interpreted `Expression<>` | `((IEnumerable<int>)array).Contains(x)` / `Enumerable.Contains(array, x)`; `Enumerable.Reverse(arr)` |
| A property named like the discriminator (`Type` with `TypeDiscriminatorPropertyName="Type"`) | Rename it or add `[JsonIgnore]` |
| `[Obsolete]` used as an implicit `[XmlIgnore]` | Add `[XmlIgnore]` explicitly, or `AppContext.SetSwitch("Switch.System.Xml.IgnoreObsoleteMembers", true)` |
| `BinaryFormatter` | Always throws since .NET 9; migrate the format |
| The `Correlation-Context` baggage header | W3C `baggage` is the default; legacy via `CreatePreW3CPropagator` |

---

## 4. GOTCHAS: .NET 10 breaking changes that bite apps

**Servicing changes inside the 1xx band** (newer than most model training data). The Microsoft migrate skill does **not** cover these.

- **G1. Named mutexes default to user scope on Unix** (runtime **10.0.13**).
  - For cross-user sharing, pass `NamedWaitHandleOptions.None`, or set the runtimeconfig option `System.Threading.Mutex.UnsafeDefaultMutexScopeGlobal=true` (:36).
  - **A UID with no passwd entry fails mutex creation.** This is common with `docker run -u <uid>` and k8s `runAsUser`. Set `XDG_RUNTIME_DIR`, or create a user in the image (:38).
- **G2. VSTest in containers** (SDK **10.0.115** / 10.0.404). Linux shows warnings; Nano Server *fails*.
  - Fix: set `VSTEST_ARTIFACTS_BASE_DIRECTORY=/tmp` (Linux) or `C:\Windows\Temp` (Nano). The official SDK images already set it (:58-60).
- **G3. `dotnet new install` verifies template package signatures** (SDK **10.0.115** / 10.0.404). `--force` doesn't bypass it. Linux toggle: `DOTNET_NUGET_SIGNATURE_VERIFICATION=false`.
- **G4.** `dnx` bypasses `global.json` only from 10.0.302 / 10.0.400, so not on 1xx. NU1302 for HTTP `auditSources` starts at 10.0.400.

**Runtime and libraries**

- **G5. No default SIGTERM/SIGHUP handler.** `ProcessExit` and `Unloading` aren't raised, and the process dies immediately. Generic Host and ASP.NET apps are fine; plain console and container apps need `PosixSignalRegistration`.
- **G6. Configuration keeps JSON `null`.**
  - `null` now overwrites initializers. `null` bound to `int`/`bool`/enum gives `default(T)` instead of throwing. Empty arrays bind as empty.
  - Fix: use nullable types, or use `""` in JSON for the old behavior.
- **G7. `BackgroundService.ExecuteAsync` runs entirely on a background thread**, including the code before the first `await`. Put startup-blocking work in the constructor, in `StartAsync` before `base.StartAsync`, or in `IHostedLifecycleService`.
- **G8. STJ throws `InvalidOperationException`** when a property name conflicts with metadata names (`$type`, `$id`, `$ref`, or a custom discriminator).
- **G9. XmlSerializer now serializes `[Obsolete]` properties.** This is a data-exposure risk. `IsError=true` throws when the serializer is created.
- **G10. `MailAddress` throws `FormatException`** on consecutive dots, for example `a..b@x.com`.
- **G11. `Uri`'s ~65K length limit is gone.** If you relied on `Uri` as a length gate, validate length yourself.
- **G12. HTTP/3 is stripped when `PublishTrimmed` or `PublishAot` is true.** Add `<Http3Support>true</Http3Support>`.
- **G13. The default propagator is W3C**: `baggage` header, strict format.
- **G14. `ActivitySamplingResult.PropagationData` with a Recorded parent now gives `Recorded=false`.** If you depended on the old value, set `ActivityTraceFlags` yourself.
- **G15. Native library probing.**
  - Single-file and NativeAOT apps no longer probe the app directory unless `DllImportSearchPath.AssemblyDirectory` is in effect.
  - `AssemblyDirectory` *alone* no longer falls back to the OS search and throws `DllNotFoundException`.
- **G16. OpenSSL.** Version 1.1.1 or later is required on Unix, or the app won't start. On macOS, `*OpenSsl` types and `AesCcm` throw `PlatformNotSupportedException`.
- **G17. Stricter or nullable crypto results.**
  - `X500DistinguishedName` is stricter off Windows (`CryptographicException`).
  - `GetKeyAlgorithmParameters` and similar can return `null`.
  - `CoseSigner.Key` can be `null`.

- **G18. New obsoletions SYSLIB0058–SYSLIB0062.** `NoWarn CS0618` doesn't suppress them; use the SYSLIB IDs.
- **G19. `BufferedStream.WriteByte` no longer flushes implicitly**.
- **G20. `DriveInfo.DriveFormat` on Linux returns kernel names** such as `ext4`, `cgroup2` and `selinuxfs`.
- **G21. New `GnuTarEntry`/`PaxTarEntry` entries have no atime or ctime**.
- **G22. Keyed services.** `GetKeyedService(type, KeyedService.AnyKey)` throws `InvalidOperationException`, and `GetKeyedServices(…AnyKey)` skips AnyKey registrations.
- **G23. The console JSON formatter no longer repeats `Message` inside `State`**.
- **G24. `ProviderAliasAttribute` moved to Logging.Abstractions.** Mixing an old `Microsoft.Extensions.Logging` with the new Abstractions gives a duplicate-type compile error.
- **G25. `System.Linq.Async` ambiguity errors.** Remove it, upgrade it to 7.0.0, or use `<ExcludeAssets>compile</ExcludeAssets>`.
- **G26. C# 14 source breaks.**
  - A `field` local inside an accessor is error **CS9272**; a member named `field` gives warning **CS9258**. Use `@field` or `this.field`.
  - A type or alias named `extension` is disallowed.
  - Span overloads now win: in interpreted expression trees, `array.Contains` binds to `MemoryExtensions`, and `arr.Reverse` becomes in-place `void`.

- **G27. Low-level type, math and SIMD changes.**
  - An `[InlineArray]` struct with explicit `StructLayout(Size=…)` throws `TypeLoadException`.
  - Generic-math shifts are masked.
  - SVE non-faulting loads need a mask.

- **G28. Browser/WASM `HttpClient` streams responses by default.** `ReadAsStreamAsync` returns a non-seekable, async-only stream. Opt out per request with `SetBrowserResponseStreamingEnabled(false)`, or globally with `DOTNET_WASM_ENABLE_STREAMING_RESPONSE`.
- **G29.** `FilePatternMatch` throws `ArgumentNullException` for a `null` stem. LDAP `DirectoryControl` parsing is strict. Casting `IDispatchEx` to `IReflect` fails.

**SDK, MSBuild and NuGet**

- **G30.** NuGetAudit is transitive, so the NU1901–NU1904 warnings can break `TreatWarningsAsErrors` builds (§1.5).
- **G31.** NU1510 warns about pruned direct references, which also breaks `TreatWarningsAsErrors` builds (§1.5).
- **G32.** NU1015 for a versionless `PackageReference` (§1.5).
- **G33.** `DefineConstants` inside MSBuild `Condition` attributes silently stops matching (§1.3).
- **G34.** Double quotes in `#:` directives are an error (§1.1). Note: the Microsoft migrate skill wrongly describes this as `#r`/`#load` quoting.
- **G35.** `dotnet new sln` creates `.slnx`. Scripts that grep `.sln` break (§1.3).
- **G36.** `--interactive` is on in terminals, and CLI or `dotnet watch` messages go to stderr, which breaks PowerShell versions below 7.2 that treat stderr as failure (§1.3).
- **G37.** A tool project with `RuntimeIdentifiers` packs per-RID packages (§1.2). `deps.json` is trimmed (§1.5). `ToolCommandName` isn't set unless `PackAsTool=true`.
- **G38.** `dotnet package list` restores first and errors on HTTP sources. `dotnet nuget sign` rejects SHA-1 (§1.5).
- **G39.** Code-coverage dynamic native instrumentation is off by default (§1.4).

**Windows Forms and WPF (titles only, )**

- WinForms:
  - API obsoletions
  - Apps referencing both WPF and WinForms must disambiguate `MenuItem` and `ContextMenu`
  - Renamed parameter in `HtmlElement.InsertAdjacentElement`
  - TreeView checkbox image truncation
  - StatusStrip uses the System RenderMode by default
  - `System.Drawing` `OutOfMemoryException` changed to `ExternalException`
- WPF:
  - Empty `ColumnDefinitions` and `RowDefinitions` are disallowed
  - Incorrect `DynamicResource` usage crashes the app

**Other titles in C10.md, not detailed here:**

- `Type.MakeGenericSignatureType` validation
- `DynamicallyAccessedMembers` annotation removed from the `DefaultValueAttribute` constructor and from trim-unsafe configuration APIs (:41, :78)
- More restricted reflection annotations (:113)
- MacCatalyst version normalization (:46)

---

## 5. GUARDS: .NET 11 only. These must NOT appear in net10.0 code.

Rule: if a symbol, flag or syntax below shows up in a `net10.0` project, replace it with the .NET 10 alternative in the right-hand column. Don't bump the TFM implicitly. Microsoft's own skills say the same.

### 5.1 Language (C# 15) and runtime

| .NET 11 / C# 15 | net10.0 alternative |
| --- | --- |
| `public union Pet(Cat, Dog, Bird);` | `abstract record Pet;` + derived records; `switch` with `_ => throw new UnreachableException` |
| `closed record class Shape;` (exhaustive switch with no default arm) | Abstract base + default arm |
| Collection expression args: `[with(capacity: n), .. xs]`, `[with(StringComparer.OrdinalIgnoreCase), "a"]` | `new List<string>(n) { … }`, `new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "a" }` |
| Indexer inside an `extension(...)` block | An extension *method* (C# 14 extension blocks don't allow indexers) |
| `break outer;` / `continue outer;` | A flag, `goto`, or extracting a method or local function and using `return` |
| `<Features>runtime-async=on</Features>` (Runtime Async) | Don't (not supported on net10.0) |
| x86-64-v2 / Arm64 LSE baseline assumptions | .NET 10 still runs on x86-64-v1 |

### 5.2 SDK, CLI, file-based apps, testing and containers

| .NET 11 only | net10.0 (SDK 10.0.1xx) alternative |
| --- | --- |
| `#:include`, `#:exclude` (also needs SDK 10.0.300), `#:include x.dll`, `#:ref` | One file; `#:project ../Lib/Lib.csproj`; or `dotnet project convert` |
| `#:property X="a b"`; `#:package P@1 Aliases=A` | No quotes or metadata; put them in `Directory.Build.props` |
| `dotnet run -e KEY=VAL` | Set the env var in the shell or in `launchSettings` `environmentVariables` |
| `$(Prop)` expansion in launch-profile `commandLineArgs` | Literal values |
| `dotnet reference add --file app.cs …`; `dotnet reference add` with no `--project` from a project folder | Edit `#:project` by hand; pass `--project` |
| `dotnet format app.cs`, `dotnet format --framework` | — |
| `dotnet new slnf …` / `dotnet sln X.slnf add` | Hand-edit the `.slnf` JSON |
| `DOTNET_TEST_RUNNER=Microsoft.Testing.Platform` | `global.json` `test.runner` |
| `dotnet test --no-dependencies`, `--ucr`, `--timeout 90s`, `--results-directory-layout per-module`, `--artifacts-path` (MTP), `--collect-test-map`/`--affected-tests`, `dotnet test dirs.proj` | Per-module MTP options after the project; no run-level timeout |
| `dotnet new xunit --xunit-version v3`, `dotnet new nunit --test-runner …`, `androidtest`/`iostest` templates | Add packages by hand |
| `<UseOptimizedPublish>true</UseOptimizedPublish>` | — |
| `-p:SOURCE_DATE_EPOCH=…` reproducible images, `ContainerPushNoCache`, Podman multi-arch, `wslc`/`container` runtime preference | — |
| `dotnet nuget add source … --min-publish-age-hours 24` | — |
| Assuming: `Configuration` env var drives `-c`, the MSBuild server and NativeAOT CLI are on by default (`DOTNET_CLI_ENABLEAOT`), the "Using launch settings" notice goes to stderr, `dotnet watch --device` | Not true on 10 |

### 5.3 Libraries

| .NET 11 API | net10.0 alternative |
| --- | --- |
| `Process.Run/RunAsync`, `Process.RunAndCaptureText/RunAndCaptureTextAsync` (`ProcessTextOutput`), `process.ReadAllText/ReadAllBytes/ReadAllLines(Async)`, `ProcessOutputLine` | `RedirectStandardOutput/Error` + concurrent `ReadToEndAsync` + `WaitForExitAsync` (§2) |
| `Process.StartAndForget`, `ProcessStartInfo.StartDetached`, `KillOnParentExit` | `Process.Start(psi)?.Dispose`; Windows job objects via P/Invoke |
| `SafeProcessHandle.Start/ProcessId/Kill/Signal/WaitForExit(Async)/Resume/Open/TryOpen`; `ProcessStartInfo.StartSuspended` | `Process` APIs; no suspended start |
| `ProcessStartInfo.InheritedHandles`, `StandardInputHandle/StandardOutputHandle/StandardErrorHandle` | Default redirection |
| `Process.TryGetProcessById(id, out p)` | `try { Process.GetProcessById(id) } catch (ArgumentException) { }` |
| `process.Signal(PosixSignal.SIGTERM)`, `WaitForExitStatus(Async)`, `TryWaitForExitStatus`, `ProcessExitStatus` | `process.Kill` (or P/Invoke `kill`); `WaitForExitAsync` + `ExitCode` |
| `ReadOnlyMemoryStream`, `WritableMemoryStream`, `ReadOnlySequenceStream`, `StringStream` | `new MemoryStream(bytes, writable: false)`; `new MemoryStream(Encoding.UTF8.GetBytes(s))`; `seq.ToArray` |
| `string.Contains/StartsWith/EndsWith/IndexOf/Replace/Split/Trim(Rune…)`, `TextInfo.ToLower/ToUpper(Rune)`, `char.Equals(char, StringComparison)` | `rune.ToString` with the string overloads; `Rune.ToUpper(r, culture)`; `string.Equals(a.ToString, b.ToString, cmp)` |
| `StringBuilder.MoveChunks(sb)` | `var s = sb.ToString; sb.Clear;` |
| New `Base64.EncodeToChars/EncodeToString/EncodeToUtf8/DecodeFromChars/DecodeFromUtf8` overloads | `Convert.ToBase64String` / `Convert.FromBase64String` / `Convert.TryFromBase64Chars` |
| `Utf16.IsValid`, `Utf8.IndexOfInvalidSubsequence`, `Utf16.IndexOfInvalidSubsequence` | `Utf8.IsValid(bytes)` (**UNVERIFIED**: .NET 8 API); a `Rune.DecodeFromUtf16` loop |
| STJ: `JsonNamingPolicy.PascalCase`, `JsonKnownNamingPolicy.PascalCase`, `[JsonNamingPolicy(...)]` on a type or member | Default options (null policy) keep C# names as-is; with `JsonSerializerDefaults.Web` set `PropertyNamingPolicy = null`; otherwise a custom `JsonNamingPolicy` subclass or `[JsonPropertyName]` |
| STJ: `options.GetTypeInfo<T>`, `options.TryGetTypeInfo<T>(out JsonTypeInfo<T>?)` | `(JsonTypeInfo<T>)options.GetTypeInfo(typeof(T))`; `options.TryGetTypeInfo(typeof(T), out JsonTypeInfo? ti)` (**UNVERIFIED**: .NET 8 API) |
| STJ: type-level `[JsonIgnore(Condition = …)]` on a class | Per-member `[JsonIgnore(Condition=…)]` or `options.DefaultIgnoreCondition` |
| STJ: `JsonSerializer.SerializeAsyncEnumerable(stream or pipe, items, topLevelValues: true)` (JSONL) | Array: `SerializeAsync<IAsyncEnumerable<T>>(…)`; JSONL: loop `SerializeAsync(item)` + write `'\n'` |
| STJ: unions (`JsonUnionAttribute`, `JsonUnionTypeStructuralClassifier`, `JsonTypeClassifierFactory`, `options.TypeClassifiers`), F# DU support | `[JsonPolymorphic]` + `[JsonDerivedType(typeof(D), "d")]` |
| STJ: `InferClosedTypePolymorphism`; open-generic `[JsonDerivedType(typeof(Derived<>))]`; open-generic `[JsonConverter(typeof(Conv<>))]` | Explicit closed `[JsonDerivedType]` per type; a `JsonConverterFactory` |
| STJ: `[JsonExtensionData] IReadOnlyDictionary<…>`, `IReadOnlySet<T>` contract, source-gen private/protected `[JsonInclude]`, inaccessible `[JsonConstructor]`, `in`/`ref`/`out` ctor parameters | `Dictionary<string, JsonElement>`/`JsonObject`; `HashSet<T>`; public or internal members |
| `Utf8JsonWriter.Reset(stream, JsonWriterOptions)` | `writer.Reset(stream)` (same options) or a new writer |
| `RegexOptions.AnyNewLine` | `text.ReplaceLineEndings("\n")` + `RegexOptions.Multiline` |
| `CborReader` incremental (`isFinalBlock:false`, `SlideData`, `NeedsMoreData`) | Buffer the full payload |
| `ZipArchiveEntry.Open(FileAccess)`/`OpenAsync(FileAccess, ct)`, `entry.CompressionMethod`/`ZipCompressionMethod`, password `Open(ReadOnlySpan<char>)`, `ZipEncryptionMethod` | `entry.Open`/`OpenAsync(ct)`; no in-box password ZIP |
| `DeflateEncoder/Decoder`, `ZLibEncoder/Decoder`, `GZipEncoder/Decoder` (+ `Reset`) | `DeflateStream`/`ZLibStream`/`GZipStream` over a `MemoryStream` (`BrotliEncoder` already exists) |
| **Zstandard**: `ZstandardStream`, `ZstandardEncoder`, `ZstandardDictionary.Train/Create`, `ZstandardCompressedContent` | `BrotliStream`/`GZipStream`, or a third-party zstd package |
| `TarFile.CreateFromDirectory(..., format: TarEntryFormat.Gnu)` (format overloads) | `new TarWriter(stream, TarEntryFormat.Gnu)` + `WriteEntryAsync(file, name)` |
| LINQ: **`FullJoin`**; `Join`/`GroupJoin`/`LeftJoin`/`RightJoin` **without a result selector** (tuple overloads) | `LeftJoin(…, (o, i) => (o, i))`; `FullJoin` = `LeftJoin` ∪ (`RightJoin` where outer is null); `Join(…, (a, b) => (a, b))` |
| `Decimal32/Decimal64/Decimal128`, `INumberBase<T>.TryParsePartial`, `Complex<T>`, `BitConverter` BFloat16 methods, `double.ToString("X")` + `NumberStyles.HexFloat` | `decimal`/`double`; `int.TryParse(span[..idx], …)`; `System.Numerics.Complex`; `BitConverter.DoubleToInt64Bits(d).ToString("X16")` |
| `Random.NextInteger<T>`, `Random.NextBinaryFloat<T>` | `Random.Shared.Next(min, max)`, `NextInt64`, `NextDouble`, `NextSingle` |
| `Vector128.CreateGeometricSequence/CreateAlternatingSequence/CreateHarmonicSequence/Zip/Unzip*/Concat*/Reverse` | `Vector128.Create(...)`, `Vector128.Shuffle(...)` |
| `SafeFileHandle.Type`, `SafeFileHandle.CreateAnonymousPipe(...)`; `RandomAccess` on pipes | `AnonymousPipeServerStream`/`AnonymousPipeClientStream` |
| `new BitArray(ReadOnlySpan<…>)`, `BitArray.PopCount` | `new BitArray(span.ToArray)`; a counting loop |
| `EqualityComparer<T>.Create(p => p.Name)` (key selector) | `EqualityComparer<T>.Create((a, b) => a?.Name == b?.Name, x => x.Name.GetHashCode)` (**UNVERIFIED**: .NET 8 overload) |
| `UnionAttribute`, `IUnion`, `Type.GetNullableUnderlyingType`, `MetadataLoadContext.GetLoadContext(asm)`, `AssemblyLoadContext.SetAssemblyLocationOverride`, `Uri.UriSchemeData`, `StringSyntaxAttribute.CSharp/FSharp/VisualBasic` | `Nullable.GetUnderlyingType(t)`; `"data"`; string literals |
| `[ConfigurationIgnore]` | No setter, or move it out of the options class |
| `MemoryCache` OTel meter (`dotnet.cache.*`), new `MemoryCache(IOptions, ILoggerFactory, IMeterFactory)` constructor | `TrackStatistics = true` + `GetCurrentStatistics` (**UNVERIFIED**: .NET 7 API) + your own instruments |
| `OptionsBuilder<T>.Validate<TValidator>`; `IAsyncValidateOptions<T>`, `IAsyncStartupValidator` (`IStartupValidator` is obsolete in 11) | `services.AddSingleton<IValidateOptions<T>, V>` + `.ValidateOnStart` |
| `ChangeToken.OnChange(…, Func<Task>)`; `HybridCache.GetOrCreateAsync` factory-context overloads | The `Action` overload; pass `HybridCacheEntryOptions` |
| `AsyncValidationAttribute`, `IAsyncValidatableObject`, `Validator.ValidateObjectAsync/TryValidateObjectAsync/ValidatePropertyAsync/ValidateValueAsync`, `ValidationAttribute.FormatMessage` | Sync `Validator.TryValidateObject` + explicit async service checks; `FormatErrorMessage(name)` |
| `services.AddTracing(t => t.EnableTracing(...))`, `ActivitySourceFactory`, deriving from `ActivitySource` (unsealed in 11) | OpenTelemetry `AddSource(...)` or an `ActivityListener` |
| Generic `[LoggerMessage]` methods | Non-generic signatures |
| `X25519DiffieHellman` (+`Cng`/`OpenSsl`) | `ECDiffieHellman` (NIST curves) or `MLKem` |
| `CryptographicOperations.FixedTimeEquals(span, (byte)0x42)` | `FixedTimeEquals(span, otherSpan)` |
| **Unpadded** `Aes.EncryptKeyWrap/DecryptKeyWrap/TryDecryptKeyWrap/GetKeyWrapLength` (RFC 3394) | Only padded KWP (`EncryptKeyWrapPadded`/`DecryptKeyWrapPadded`) is in .NET 10 |
| `CompositeMLKem` (SYSLIB5006), `Hpke`/`HpkeSuite`/`HpkeKem`/`HpkeKdf`/`HpkeAead` (SYSLIB5009), ML-KEM recipients in `EnvelopedCms` | `MLKem` (pure) only |
| `TlsContext`/`TlsSession`/`TlsBufferSession`/`TlsSocketSession`/`TlsOperationStatus` (SYSLIB5007) | `SslStream` |
| `GZipCompressedContent`, `BrotliCompressedContent`, `ZstandardCompressedContent` | A custom `HttpContent` over `GZipStream` + `Content-Encoding: gzip` |
| `SocketsHttpHandler.ShouldEvictConnection`, `InitialHttp2MaxConcurrentStreams` | `PooledConnectionLifetime` |
| `Dns.ResolveSrv/ResolveMx/ResolveTxt/ResolveCName/ResolvePtr/ResolveNs(+Async)`, `DnsResolver`, `DnsResolverOptions`, `DnsResult<T>` | `Dns.GetHostAddressesAsync` (A/AAAA only) or a third-party DNS client |
| `QuicStream.Priority`/`DefaultPriority`; `MediaTypeNames.Video.Mp4` etc. | —; `"video/mp4"` |

### 5.4 .NET 11 *behaviors* that net10.0 code must not rely on

- ZIP reads validate CRC32 (C11:34; ). Corrupt archives can still read "fine" on 10.
- Deflate and GZip write headers even for empty output.
- Correctly rounded decimal↔double and `Math.Round`.
- Saturating float→small-int conversions (C11:107).
- `FORCE_COLOR` honored.
- HTTP/2 auto-downgrade for NTLM/Negotiate. On 10, set `request.Version = HttpVersion.Version11` (my suggestion).
- `IHost.RunAsync` throws when a `BackgroundService` fails (C11:85).
- Empty strings override earlier configuration providers (C11:82).
- Some `Microsoft.Extensions.*` packages are in the shared framework (C11:88).

### 5.5 Grep guard (regex for CI or review on net10.0 sources)

```
RunAndCaptureText|Process\.Run(Async)?\(|StartAndForget|KillOnParentExit|StartDetached|StartSuspended|InheritedHandles|TryGetProcessById|WaitForExitStatus|ProcessExitStatus|ProcessOutputLine|\.Signal\(PosixSignal|JsonNamingPolicy\.PascalCase|JsonKnownNamingPolicy\.PascalCase|\[JsonNamingPolicy\(|GetTypeInfo<|TryGetTypeInfo<|SerializeAsyncEnumerable|topLevelValues|InferClosedTypePolymorphism|JsonUnion|TypeClassifier|\bFullJoin\b|Zstandard|(Deflate|ZLib|GZip)(En|De)coder|ReadOnlyMemoryStream|WritableMemoryStream|ReadOnlySequenceStream|\bStringStream\b|MoveChunks|RegexOptions\.AnyNewLine|\bDecimal(32|64|128)\b|TryParsePartial|\bComplex<|NextInteger<|NextBinaryFloat<|X25519DiffieHellman|\b(En|De)cryptKeyWrap\(|CompositeMLKem|\bHpke|Dns\.Resolve(Srv|Mx|Txt|CName|Ptr|Ns)|\bDnsResolver\b|CompressedContent\b|ShouldEvictConnection|InitialHttp2MaxConcurrentStreams|MediaTypeNames\.Video|UriSchemeData|GetNullableUnderlyingType|ConfigurationIgnore|IAsyncStartupValidator|IAsyncValidateOptions|AsyncValidationAttribute|ValidateObjectAsync|\.AddTracing\(|CreateAnonymousPipe|\.PopCount\(\)|\bunion\s+\w+\s*\(|\bclosed\s+(record|class)\b|\[\s*with\s*\(|\b(break|continue)\s+[A-Za-z_]\w*\s*;|runtime-async|^#:(include|exclude|ref)\b|^#:property\s+\w+\s*=\s*"|DOTNET_TEST_RUNNER|min-publish-age-hours|UseOptimizedPublish|SOURCE_DATE_EPOCH|ContainerPushNoCache
```

Also check that every `TargetFramework`/`#:property TargetFramework` is `net10.0`, and that `global.json` `sdk.version` stays on `10.0.1xx`.

---

## 6. What Microsoft's skills already cover (point to them, don't duplicate)

| Skill (under) | Covers | Gaps or notes |
| --- | --- | --- |
| `dotnet-upgrade/skills/migrate-dotnet9-to-dotnet10/SKILL.md` (+ `references/`) | Most of §4: SIGTERM, BackgroundService, config nulls, NU1510/NU1015, SLNX, System.Linq.Async, SYSLIB0058-62, C# 14 `field`/`extension`/span, STJ name conflict, XmlSerializer, MailAddress, Uri, Ubuntu images, OpenSSL, crypto renames, Http3Support, AnyKey, ProviderAlias (SKILL.md:108-206) | **Missing:** G1-G3 servicing changes (named mutex 10.0.13, VSTest artifacts 10.0.115, template signatures 10.0.115) and the DefineConstants-at-evaluation change; NuGetAuditMode mitigations are mentioned only. **Wrong:** the `#r`/`#load` quoting claim (references/sdk-msbuild-dotnet9to10.md:18); the real change is to `#:` directives. Covers none of §1-§2 new features. |
| `dotnet11/skills/process-api-net11/SKILL.md` | .NET 11 Process APIs (5.3, first rows) | Explicitly "DO NOT USE FOR projects that must remain on .NET 10" (SKILL.md:7,29-31). Our net10 alternatives are not covered. |
| `dotnet11/skills/system-text-json-net11/SKILL.md` | `JsonNamingPolicy.PascalCase`, `GetTypeInfo<T>`, `TryGetTypeInfo<T>` only (SKILL.md:1-28) | Other STJ-11 guards (unions, JSONL, closed polymorphism, type-level naming and ignore, open-generic converters) are not covered. |
| `dotnet-advanced/skills/csharp-scripts/SKILL.md` | File-based apps, including the SDK-band caveats for `#:include`/`#:exclude` (10.0.300+) (SKILL.md:32,143-163) | Documents `#:ref` with `ExperimentalFileBasedProgramEnableRefDirective` (:115-133). Per the docs, `#:ref` is .NET 11. Treat it as off-limits on 1xx. |
| `dotnet-test-migration/skills/migrate-vstest-to-mtp/SKILL.md` | `global.json` `test.runner`, `TestingPlatformDotnetTestSupport` removal, filter translation (SKILL.md:1-14) | — |
| `dotnet-upgrade/skills/migrate-dotnet10-to-dotnet11/SKILL.md` | Upgrading only | Says it covers ".NET 11 is in preview … through Preview 3" (SKILL.md:14,23), so it is stale relative to the GA docs. |

---

## 7. Known doc inconsistencies and unverified items

1. **Base64**: the .NET 10 PEM sample uses `Base64.DecodeFromUtf8/DecodeFromChars` returning arrays. The .NET 11 page lists them as new. The .NET 10 snippet project targets net11.0. Treat the array overloads as .NET 11.
2. **LeftJoin/RightJoin** appear under a .NET 11 heading. The overview names only `FullJoin` and the tuple overloads as new, and  calls them ".NET 10 `LeftJoin` and `RightJoin`". The selector-less tuple overloads are .NET 11.
3. `AppContext.GetData` keys for file-based apps, `X509CertificateLoader` member names, the `TryGetTypeInfo(Type, out)` and `EqualityComparer<T>.Create(equals, hash)` overloads, `Utf8.IsValid`, `MemoryCache.GetCurrentStatistics`, and the `ExportPkcs12` argument order all come from API memory (**UNVERIFIED** here).
4. Commands with no version tag in the docs (check `--help` on 10.0.1xx): `dotnet run -` (stdin), `dotnet clean file-based-apps`, `<app>.run.json`, `dotnet user-secrets --file`, `dotnet package add/update --file`, `dotnet package update`.
