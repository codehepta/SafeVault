# ASP.NET Core 10 reference (loaded on demand by the aspnetcore-10 skill)

Distilled from Microsoft's official docs (dotnet/AspNetCore.Docs and dotnet/docs, November 2026):
- What's new in ASP.NET Core 10: https://learn.microsoft.com/aspnet/core/release-notes/aspnetcore-10.0
- Breaking changes in .NET 10 (ASP.NET Core section): https://learn.microsoft.com/dotnet/core/compatibility/10
- Minimal API validation: https://learn.microsoft.com/aspnet/core/fundamentals/minimal-apis
- OpenAPI in ASP.NET Core: https://learn.microsoft.com/aspnet/core/fundamentals/openapi/aspnetcore-openapi
- What's new in ASP.NET Core 11 (for the guards): https://learn.microsoft.com/aspnet/core/release-notes/aspnetcore-11

"verified" = compiled and/or run on SDK 10.0.115 by the tree's checks. "(unverified)" = API name not stated in
the docs; confirm with `api-exists.cs` or a build before relying on it.

## 1. FACTS (ASP.NET Core 10)

### 1.1 Minimal APIs: built-in validation (`Microsoft.Extensions.Validation`)

- **Enable it** with `builder.Services.AddValidation;`. It validates the **query, header and request body** (`:5-7`). Rules come from `System.ComponentModel.DataAnnotations` attributes, custom `ValidationAttribute` subclasses and `IValidatableObject` (`:9-12`). A failure returns **400 Bad Request** with the error details (`:14`).
- **Discovery.** The generator finds types used in Minimal API handler signatures, plus their base types. It adds an endpoint filter to each endpoint.
- **Source-generator rule.** The generator only discovers types in the assembly that calls `AddValidation`. Call it from every assembly that declares endpoints or models. The documented pattern is one extension method per library, each calling `services.AddValidation`, all called from the host. A plain `Microsoft.NET.Sdk` class library also needs a `PackageReference` to `Microsoft.Extensions.Validation`.
- **Package and namespace** are both `Microsoft.Extensions.Validation`. Public APIs and behavior are unchanged; old references redirect. The resolver APIs underneath are **experimental**. `AddValidation` and the built-in filter are stable.
- **No extra MSBuild is needed.** The official net10.0 validation sample's csproj contains only TFM, Nullable and ImplicitUsings.
- **Records** work like classes:
  ```csharp
  public record Product([Required] string Name, [Range(1, 1000)] int Quantity);
  app.MapPost("/products", (Product product) => TypedResults.Ok(product));
  ```
- **Attributes on parameters** are supported, and you can **disable validation per endpoint**:
  ```csharp
  app.MapPost("/products",
      ([EvenNumber(ErrorMessage = "Product ID must be even")] int productId, [Required] string name)
          => TypedResults.Ok(productId))
      .DisableValidation;
  ```
- **Order and short-circuit.**
  1. Property attributes and values run first, including each non-null collection element.
  2. Type-level attributes run next.
  3. `IValidatableObject.Validate` runs last.
  - An error at any step skips the rest. `IValidatableObject` runs only when property validation succeeds (`:222`).
- **Nested objects and collections** are traversed. Error keys look like `Customer.ShippingAddress.Street` and `OrderItems[0].Description`.
- **`[ValidatableType]`** (namespace `Microsoft.Extensions.Validation`) is needed for Blazor root form models. It is also needed for any root type the generator can't discover from a Minimal API signature. Types reachable from that root are included automatically.
- **`[SkipValidation]`** can go on a property, a parameter or a type. On a type it also skips nested properties.
- **Experimental in .NET 10.** `ValidatableTypeAttribute` and `SkipValidationAttribute` are experimental in .NET 10.
  - Web SDK or Razor SDK projects that contain `.razor` files auto-generate internal equivalents, `Microsoft.Extensions.Validation.Embedded.ValidatableType` and `.SkipValidation` (`:587`).
  - In plain class libraries the attributes raise **`ASP0029`** (`:589-591`). Fix it with `<NoWarn>$(NoWarn);ASP0029</NoWarn>`, a `#pragma`, `.editorconfig`, or a hand-declared `internal sealed class ValidatableTypeAttribute` in namespace `Microsoft.Extensions.Validation.Embedded` (`:593-631`).
- **Models can't be declared in `.razor` files** because source generators can't consume each other's output.
- **Custom attributes** should pass `validationContext.MemberName` when building `ValidationResult`. Services come from `validationContext.GetService<T>` or `GetRequiredService<T>` (`:204-218`).
- **Custom error responses.** Validation errors are formatted by the registered `IProblemDetailsService`. Official sample:
  ```csharp
  builder.Services.AddProblemDetails(options =>
  {
      options.CustomizeProblemDetails = context =>
      {
          if (context.ProblemDetails.Status == 400)
              context.ProblemDetails.Title = "Validation error occurred";
      };
  });
  builder.Services.AddValidation;
  ```
- **Unmapped JSON properties are not rejected.** To reject them, set `JsonSerializerOptions.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow`.
- **Not for MVC or Razor Pages.** MVC keeps its own model validation.

### 1.2 Minimal APIs: other features

- **Empty form strings become null.** `[FromForm]` complex objects now turn empty strings into `null` for nullable value types instead of failing to parse, for example `DateOnly? DueDate`.
- **JSON is read through PipeReader** in MVC, Minimal APIs and `ReadFromJsonAsync`, with no code change. A custom `JsonConverter` must handle `Utf8JsonReader.HasValueSequence`, or data can go missing or throw `ArgumentOutOfRangeException` (`:9`). The temporary escape hatch is the AppContext switch `"Microsoft.AspNetCore.UseStreamBasedJsonParsing"` = `true` (`:11`). Quick fix: `var span = reader.HasValueSequence ? reader.ValueSequence.ToArray : reader.ValueSpan;` (`:15-20`).
- **`RedirectHttpResult.IsLocalUrl(url)`** guards against open redirects:
  ```csharp
  if (RedirectHttpResult.IsLocalUrl(url)) { return Results.LocalRedirect(url); }
  ```
- **Top-level `Program` for tests.** A source generator emits `public partial class Program`, and an analyzer tells you to remove a hand-written declaration.
- **`TypedResults` is supported in controller-based APIs in .NET 10**, as `Task<Results<Ok<Product>, NotFound>>`.

### 1.3 Server-Sent Events (SSE)

- **API.** `TypedResults.ServerSentEvents(...)` works in both Minimal APIs and controllers. The item type is `SseItem<T>` in **`System.Net.ServerSentEvents`**.
- **The three call shapes** in the official sample:
  ```csharp
  // (a) IAsyncEnumerable<string> + optional eventType                     (:21-22)
  return TypedResults.ServerSentEvents(GetHeartRate(cancellationToken), eventType: "heartRate");
  // (b) IAsyncEnumerable<T> (T serialized as JSON) + optional eventType   (:40-41)
  return TypedResults.ServerSentEvents(GetHeartRate(cancellationToken), eventType: "heartRate");
  // (c) IAsyncEnumerable<SseItem<T>>  -- NO eventType parameter            (:62)
  yield return new SseItem<int>(heartRate, eventType: "heartRate")
               { ReconnectionInterval = TimeSpan.FromMinutes(1) };      // (:54-57)
  return TypedResults.ServerSentEvents(GetHeartRate(cancellationToken));
  ```
  The iterator takes `[EnumeratorCancellation] CancellationToken` (`:10-11`). The `SseItem<T>` overload has no `eventType` because each item carries its own. For one event name across the stream, pass a plain `IAsyncEnumerable<T>` with `eventType`.
- **Always go through `TypedResults.ServerSentEvents`.** Returning `IAsyncEnumerable<SseItem<T>>` directly compiles, but it is serialized as JSON instead of SSE.
- **Controllers** return it as `IResult`.
- **Return-type name.** The docs don't name the concrete result type. It is `ServerSentEventsResult<T>` in `Microsoft.AspNetCore.Http.HttpResults` (unverified).
- **No `itemSchema` in .NET 10.** Describing SSE streams with OpenAPI 3.2 `itemSchema` is an 11-only feature.

### 1.4 OpenAPI (`Microsoft.AspNetCore.OpenApi`)

- **Setup.** Install the `Microsoft.AspNetCore.OpenApi` package, then call `builder.Services.AddOpenApi` and `app.MapOpenApi` (`:63-66`).
  - Default route: `/openapi/{documentName}.json` (`:226`). Default document name: `v1` (`:172`).
  - Restrict the endpoint to Development.
- **OpenAPI 3.1 is the default in .NET 10**. To change it:
  ```csharp
  builder.Services.AddOpenApi(options =>
  {
      options.OpenApiVersion = Microsoft.OpenApi.OpenApiSpecVersion.OpenApi3_0; // or OpenApi3_1
  });
  ```
 `OpenApi3_2` arrives only with Microsoft.OpenApi 3.x in ASP.NET Core 11.
- **Build-time generation.** Add the `Microsoft.Extensions.ApiDescription.Server` package. Then set `<OpenApiGenerateDocumentsOnBuild>true</OpenApiGenerateDocumentsOnBuild>` and, optionally, `<OpenApiDocumentsDirectory>`. Pick the version with `<OpenApiGenerateDocumentsOptions>--openapi-version OpenApi3_1</OpenApiGenerateDocumentsOptions>`. Build-time generation runs the app's entry point against a mock server, so guard any DB or config side effects.
- **How 3.1 output changes:**
  - Nullable types lose `nullable: true`. `type` becomes an array that includes `null`.
  - Nullable complex types and collections use `oneOf` with `null`.
  - C# `int` and `long` lose `type: integer` and get a digits-only `pattern` when `JsonSerializerOptions.NumberHandling = AllowReadingFromString`, which is the web default. Set `NumberHandling = Strict` to get `type: integer` back.
  - Property descriptions are emitted as siblings of `$ref`.
- **YAML** is served when the route ends in `.yaml` or `.yml`. Only the runtime endpoint supports it, not build time:
  ```csharp
  app.MapOpenApi("/openapi/{documentName}.yaml");
  ```
- **XML doc comments flow into the document.**
  - Requires `<GenerateDocumentationFile>true</GenerateDocumentationFile>`. A source generator reads comments from the app assembly and its project references (`:11`).
  - Comments on **lambdas are not captured**. Move the handler to a named method with `///` comments and call `app.MapGet("/hello", Hello)` (`:13-43`).
  - To disable, remove the analyzer `Microsoft.AspNetCore.OpenApi.SourceGenerators.dll` in a `BeforeTargets="CoreCompile"` target (`:50-62`).
  - To include other assemblies' XML, add them to `AdditionalFiles`.
  - XML comments on `[AsParameters]` class properties are processed.
- **Response descriptions** can be set on `[ProducesResponseType]`, `[Produces]` and `[ProducesDefaultResponseType]`. This works for controllers and Minimal APIs:
  ```csharp
  [ProducesResponseType<IEnumerable<WeatherForecast>>(StatusCodes.Status200OK, Description = "The weather forecast for the next 5 days.")]
  ```
- **Per-endpoint metadata APIs in 10:**
  - Minimal API methods: `.WithSummary`, `.WithDescription`, `.WithTags`, `.Produces<T>`, `.ProducesProblem`, `.ExcludeFromDescription`.
  - Attribute equivalents: `[EndpointSummary]`, `[EndpointDescription]`, `[Tags]`, `[ExcludeFromDescription]`, `[ApiExplorerSettings]`.
  - Citations:.
- **Endpoint-specific operation transformer**:
  ```csharp
  app.MapGet("/old",  => "...")
     .AddOpenApiOperationTransformer((operation, context, cancellationToken) =>
     {
         operation.Deprecated = true;
         return Task.CompletedTask;
     });
  ```
- **Generate schemas inside transformers.** All transformer contexts have `context.GetOrCreateSchemaAsync(Type, ApiParameterDescription?, ct)`. Operation and schema contexts also get `context.Document`, so you can call `document.AddComponent`. Sample:
  ```csharp
  var errorSchema = await context.GetOrCreateSchemaAsync(typeof(ProblemDetails), null, cancellationToken);
  context.Document?.AddComponent("Error", errorSchema);
  operation.Responses ??= new OpenApiResponses;
  operation.Responses["4XX"] = new OpenApiResponse
  {
      Description = "Bad Request",
      Content = new Dictionary<string, OpenApiMediaType>
      {
          ["application/problem+json"] = new OpenApiMediaType { Schema = new OpenApiSchemaReference("Error", context.Document) }
      }
  };
  ```
- **Transformer order:** schema transformers run before operation transformers, which run before document transformers. Each runs per document.
- **`IOpenApiDocumentProvider`** can be injected from DI to read the document outside a request.
- **Smaller changes:**
  - MVC form-data enum parameters use the real enum type.
  - Unknown HTTP methods such as **QUERY are excluded**.
  - Output uses the invariant culture.
  - JSON Patch request bodies are documented as `application/json-patch+json` with a full schema (`:31-33`).
- **Templates and AOT.** The `webapiaot` template includes OpenAPI; pass `--no-openapi` to opt out. OpenAPI supports trimming and Native AOT.
- **No UI is bundled**, and UIs should be enabled in Development only.
  - Swagger UI: install `Swashbuckle.AspNetCore.SwaggerUi` and call `app.UseSwaggerUI(o => o.SwaggerEndpoint("/openapi/v1.json", "v1"))`.
  - Scalar: install `Scalar.AspNetCore` and call `app.MapScalarApiReference`.

#### 1.4.1 Microsoft.OpenApi v1 → v2 migration (ASP.NET Core 10 ships Microsoft.OpenApi **2.0.0 GA**)

- **Version.** ASP.NET Core 10 upgraded to Microsoft.OpenApi 2.0.0 GA. No further breaking changes are expected in 10.
- **Who has to change.** Any document, operation or schema transformer. The changes are needed **even if you emit 3.0**.
- **Namespace:** `using Microsoft.OpenApi.Models;` (.NET 9 sample) becomes **`using Microsoft.OpenApi;`** (.NET 10 sample).
  - Types live in `Microsoft.OpenApi`, for example `Microsoft.OpenApi.OpenApiSpecVersion` and `Microsoft.OpenApi.OpenApiOperation`.
- **Entities are interfaces.** An `IOpenApiSchema` is either an inline `OpenApiSchema` or an `OpenApiSchemaReference`. Interface properties are get-only, so cast to the concrete type before mutating:
  ```csharp
  if (parameter.Name == "sort" && parameter is OpenApiParameter concreteParam)
      concreteParam.Example = JsonValue.Create("asc");
  ```
- **`OpenApiSchema.Nullable` was removed.** Check whether `OpenApiSchema.Type` includes `JsonSchemaType.Null`, for example `schema.Type?.HasFlag(JsonSchemaType.Null)` (unverified).
- **`OpenApiAny` was removed in favor of `System.Text.Json.Nodes.JsonNode`**. Exact diff from:
  ```diff
  -       schema.Example = new OpenApiObject
  +       schema.Example = new JsonObject
          {
  -           ["date"] = new OpenApiString(DateTime.Now.AddDays(1).ToString("yyyy-MM-dd")),
  +           ["date"] = DateTime.Now.AddDays(1).ToString("yyyy-MM-dd"),
  -           ["temperatureC"] = new OpenApiInteger(0),
  +           ["temperatureC"] = 0,
  -           ["summary"] = new OpenApiString("Bracing"),
  +           ["summary"] = "Bracing",
          };
  ```
- **Other 2.0 breaks:** "Ephemeral object properties are now in Metadata" and "Use HTTP Method Object Instead of Enum", which means operation dictionaries are keyed by `HttpMethod`, not `OperationType`.
- **Security scheme, before and after:**
  ```csharp
  // BEFORE (.NET 9, Microsoft.OpenApi 1.x) —
  using Microsoft.OpenApi.Models;
  var requirements = new Dictionary<string, OpenApiSecurityScheme> { ["Bearer"] = new OpenApiSecurityScheme { /*...*/ } };
  document.Components ??= new OpenApiComponents;
  document.Components.SecuritySchemes = requirements;
  operation.Value.Security.Add(new OpenApiSecurityRequirement
  {
      [new OpenApiSecurityScheme { Reference = new OpenApiReference { Id = "Bearer", Type = ReferenceType.SecurityScheme } }] = Array.Empty<string>
  });

  // AFTER (.NET 10, Microsoft.OpenApi 2.x) —
  using Microsoft.OpenApi;
  var securitySchemes = new Dictionary<string, IOpenApiSecurityScheme>
  {
      ["Bearer"] = new OpenApiSecurityScheme
      {
          Type = SecuritySchemeType.Http, Scheme = "bearer",
          In = ParameterLocation.Header, BearerFormat = "Json Web Token"
      }
  };
  document.Components ??= new OpenApiComponents;
  document.Components.SecuritySchemes = securitySchemes;
  foreach (var operation in document.Paths.Values.SelectMany(path => path.Operations))
  {
      operation.Value.Security ??= [];
      operation.Value.Security.Add(new OpenApiSecurityRequirement
      {
          [new OpenApiSecuritySchemeReference("Bearer", document)] = []
      });
  }
  ```
- **The schema-transformer signature is unchanged:** `options.AddSchemaTransformer((schema, context, ct) => { if (context.JsonTypeInfo.Type == typeof(decimal)) schema.Format = "decimal"; return Task.CompletedTask; });`.

### 1.5 JSON Patch with System.Text.Json

- **Package:** `Microsoft.AspNetCore.JsonPatch.SystemTextJson`. The current docs drop `--prerelease`: `dotnet add package Microsoft.AspNetCore.JsonPatch.SystemTextJson`.
- **Namespace:** `using Microsoft.AspNetCore.JsonPatch.SystemTextJson;`. Type: `JsonPatchDocument<T>`. Key method: `ApplyTo`.
- **Minimal API usage.** Bind the document directly as a handler parameter:
  ```csharp
  group.MapPatch("/{id}", async Task<Results<Ok<Customer>, ValidationProblem, NotFound<ProblemDetails>>>
      (AppDb db, string id, JsonPatchDocument<Customer> patchDoc) =>
  {
      // ... load customer ...
      Dictionary<string, string[]>? errors = null;
      patchDoc.ApplyTo(customer, jsonPatchError => { /* collect jsonPatchError.ErrorMessage */ });
      // if (errors != null) return TypedResults.ValidationProblem(errors);
  });
  ```
- **Controller usage.** Take `[FromBody] JsonPatchDocument<Customer> patchDoc` and call `ModelState.AddModelError` in the error callback. **No `AddNewtonsoftJson`**: the sample host only calls `AddControllers`.
- **Strongly typed builders:** `var patchDoc = new JsonPatchDocument<Person>; patchDoc.Replace(p => p.FirstName, "Jane"); patchDoc.ApplyTo(person);`.
- **Limitations:**
  - It is not a drop-in replacement and has **no dynamic or `ExpandoObject` support**.
  - It does **not** mitigate the security risks inherent to JSON Patch (`:31`).
  - `ApplyTo` **mutates in place**, so discard changes on error (`:133-134`).
  - The target's **runtime** type, not its declared type, decides which properties are patched (`:120-123`).
  - It honors `NumberHandling` and `PropertyNameCaseInsensitive` (`:115-118`).
  - Recommended mitigations: limit copy operations against DoS, use POCOs that expose only safe properties, and require authN/authZ (`:206-242`).
- **Legacy package.** The Newtonsoft-based `Microsoft.AspNetCore.JsonPatch` still ships as 10.0.0 and is called the "legacy" implementation.

### 1.6 Authentication and authorization

- **Cookie auth returns 401/403 for known API endpoints instead of redirecting.** This is a breaking behavioral change.
  - **Detected endpoints** get `IDisableCookieRedirectMetadata` automatically: `[ApiController]` endpoints, Minimal API endpoints that read or write JSON, endpoints returning `TypedResults`, and SignalR endpoints (`:13-18`).
  - **Opt back in to redirects** with `IAllowCookieRedirectMetadata`. Apply it with `.AllowCookieRedirect` or `[AllowCookieRedirect]`; it wins regardless of the order metadata is added (`:20,67-73`).
  - **Force 401/403** on an endpoint that isn't detected with `.DisableCookieRedirect`, for example `app.MapGroup("/api").DisableCookieRedirect`.
  - The `Location` header is still sent.
  - **App-wide revert:** the AppContext switch `Microsoft.AspNetCore.Authentication.Cookies.IgnoreRedirectMetadata` = `true`. Set it with `RuntimeHostConfigurationOption` in the csproj, or call `AppContext.SetSwitch` before building the host (`:48-65`).
  - Note: still uses the preview-era name `IApiEndpointMetadata`. The newer docs, `BC10` and (moniker `>= aspnetcore-10.0`), use `IDisableCookieRedirectMetadata` and `IAllowCookieRedirectMetadata`.
- **Auth metrics.**
  - Authentication: authenticated request duration, challenge, forbid, sign-in and sign-out counts.
  - Authorization: count of requests that require authorization.
  - Citation:.
- **Identity metrics** are in the `Microsoft.AspNetCore.Identity` meter. Instruments (`:12-23`):
  - User: `aspnetcore.identity.user.create.duration`, `.user.update.duration`, `.user.delete.duration`, `.user.check_password_attempts`, `.user.generated_tokens`, `.user.verify_token_attempts`.
  - Sign-in: `.sign_in.authenticate.duration`, `.sign_in.check_password_attempts`, `.sign_in.sign_ins`, `.sign_in.sign_outs`, `.sign_in.two_factor_clients_remembered`, `.sign_in.two_factor_clients_forgotten`.
- **Passkeys (WebAuthn/FIDO2) in ASP.NET Core Identity.** The Blazor Web App template includes passkey management and login.
  - **Options** via `builder.Services.Configure<IdentityPasskeyOptions>(...)`:
    - `ServerDomain` (the RP ID): set it explicitly, or make sure host headers are validated (`:86-100`).
    - `AuthenticatorTimeout`: default 5 minutes.
    - `ChallengeSize`: default 32 bytes.
  - **Registration flow:** `SignInManager.MakePasskeyCreationOptionsAsync` → `PerformPasskeyAttestationAsync` → `UserManager.AddOrUpdatePasskeyAsync` (`:510-521,622-643`).
  - **Login flow:** `MakePasskeyRequestOptionsAsync`, then `PasskeySignInAsync(credentialJson)`, or `PerformPasskeyAssertionAsync` for manual control (`:733-744,833-864`).
- **.NET 10 security gap:** `PasskeySignInAsync` does **not** call `PreSignInCheck`. Lockout and `RequireConfirmedEmail`, `RequireConfirmedPhoneNumber` and `RequireConfirmedAccount` are **not enforced** for passkey sign-in (fixed in 11:). On net10.0, check these yourself: call `PerformPasskeyAssertionAsync`, verify lockout and confirmation for the returned user, then sign in.

### 1.7 Blazor highlights (.NET 10)

- **State persistence.**
  - Declarative `[PersistentState]` on **public** properties replaces the `PersistentComponentState` and `RegisterOnPersisting` boilerplate:
    ```razor
    @code {
        [PersistentState]
        public List<Movie>? MoviesList { get; set; }
        protected override async Task OnInitializedAsync => MoviesList ??= await MovieService.GetMoviesAsync;
    }
    ```
  - Options:
    - `[PersistentState(AllowUpdates = true)]` lets enhanced navigation update the state.
    - `RestoreBehavior.SkipInitialValue` and `RestoreBehavior.SkipLastSnapshot` control what gets restored.
    - `PersistentComponentState.RegisterOnRestoring` gives imperative control over restore.
    - Citation:.
  - Services: `RegisterPersistentService` on the Razor components builder (`:349`). Custom serializers: `PersistentComponentStateSerializer<T>` (`:739-748`).
- **Not Found handling.**
  - Pass `NotFoundPage="typeof(Pages.NotFound)"` to `Router`. The `<NotFound>` render fragment is **not supported in .NET 10+**.
  - `NavigationManager.NotFound` and the `OnNotFound` event cover static SSR and global interactive rendering (`:459-482`).
  - Without the Blazor router, use `app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);` (`:486-493`).
- **Navigation.**
  - `<BlazorDisableThrowNavigationException>true</BlazorDisableThrowNavigationException>` stops `NavigateTo` throwing `NavigationException` during static SSR. The template sets it to true.
  - `NavigateTo` no longer scrolls to the top for same-page navigations (`:56-58`).
  - `NavLinkMatch.All` ignores the query string and fragment. Revert with the switch `Microsoft.AspNetCore.Components.Routing.NavLink.EnableMatchAllForQueryStringAndFragment` (`:71-73`).
- **Forms.**
  - Nested and collection validation needs three things: `AddValidation`, models in `.cs` files, and `[ValidatableType]` on the root model. Models from other assemblies are covered at `:660-665`.
  - New `InputHidden` component (`:761-786`).
- **Server.**
  - Circuit state persistence survives disconnects and pauses.
  - The template includes a `ReconnectModal` component that is CSP-friendly, with a new `components-reconnect-state-changed` event and a `retrying` state (`:60-69`).
- **WebAssembly.**
  - Set the environment with `<WasmApplicationEnvironmentName>`. The `Blazor-Environment` header and launchSettings are no longer used.
  - `HttpClient` **response streaming is on by default**. `ReadAsStreamAsync` returns `BrowserHttpReadStream`, which has no synchronous reads. Opt out with `<WasmEnableStreamingResponse>false</WasmEnableStreamingResponse>` or `requestMessage.SetBrowserResponseStreamingEnabled(false)` (`:116-136`).
  - `blazor.boot.json` is inlined into `dotnet.js` (`:260`).
  - The `BlazorCacheBootResources` property was removed (`:667-673`).
  - Other build properties: `WasmEnableHotReload` (`:700-718`), client-side fingerprinting (`:140-160`), `OverrideHtmlAssetPlaceholders` for preloading (`:212-232`), `WasmBundlerFriendlyBootConfig` (`:543-545`).
- **JS interop.** New `InvokeConstructorAsync`, `GetValueAsync<T>` and `SetValueAsync<T>`, plus synchronous in-process versions.
- **Misc.**
  - `OwningComponentBase` implements `IAsyncDisposable`.
  - QuickGrid gains a `RowClass` parameter (`:18-23`) and `HideColumnOptionsAsync` (`:89-91`).
  - Blazor metrics and tracing (`:537-541`).
  - The Blazor script is a static web asset; use `<RequiresAspNetWebAssets>true</RequiresAspNetWebAssets>` if the project has no `.razor` files (`:35-43`).
- **Antiforgery.** In 10, Blazor SSR endpoints validate tokens themselves and always generate them. Keep `app.UseAntiforgery`; it only becomes optional in 11.

### 1.8 Observability and metrics

- **Exception handler.** Exceptions that an `IExceptionHandler` handles (`TryHandleAsync` returned true) no longer log, emit the EventSource event, or add the `error.type` metric tag. Control it with `ExceptionHandlerOptions.SuppressDiagnosticsCallback`; returning `false` restores the old behavior.
- **Memory pool.** Kestrel, IIS and HTTP.sys pools now **evict idle memory automatically**. Metrics are in the `"Microsoft.AspNetCore.MemoryPool"` meter. You can inject `IMemoryPoolFactory<byte>`.
- **Auth, Identity and Blazor metrics:** see 1.6 and 1.7.
- **Tracing on 10.** The OpenTelemetry HTTP server-span tags come from **`OpenTelemetry.Instrumentation.AspNetCore`**. Before 11 the framework activity didn't carry them by default. Typical wiring is `.WithTracing(t => t.AddAspNetCoreInstrumentation)` (unverified).

### 1.9 Kestrel, HTTP and hosting

- **`.localhost` TLD.** Kestrel binds `*.localhost` to loopback. The dev cert covers `*.dev.localhost`; trust it with `dotnet dev-certs https --trust` (`:11-13`). `dotnet new web|blazor --localhost-tld` generates a project that uses it (`:15-18`).
- **HTTP.sys:** `HttpSysOptions.RequestQueueSecurityDescriptor` takes a `GenericSecurityDescriptor` and applies only when a new queue is created.
- **Memory-pool eviction:** see 1.8. **JSON PipeReader:** see 1.2.
- **Trimming:** HTTP/3 is disabled by default when you use `PublishTrimmed` (source incompatible).

### 1.10 Cross-cutting .NET 10 items that hit web code

- **`System.Linq.AsyncEnumerable` is now built in** (source-incompatible). The `System.Linq.Async` package can cause ambiguity errors. Remove it, upgrade it to v7, or set `ExcludeAssets`. Calls like `SelectAwait(...)` become `Select(async (x, ct) => ...)`.
- **Package versions.** Bump every `Microsoft.AspNetCore.*`, `Microsoft.Extensions.*` and `Microsoft.EntityFrameworkCore.*` package to **10.0.x**.

---

## 2. LEGACY → NET10 (what models write from .NET 6–9 → the .NET 10 way)

| # | Legacy pattern a model writes | .NET 10 way |
| --- | --- | --- |
| 1 | `AddSwaggerGen` / `UseSwagger` (Swashbuckle generator) | `builder.Services.AddOpenApi; app.MapOpenApi;` (package `Microsoft.AspNetCore.OpenApi`). For a UI, add `Swashbuckle.AspNetCore.SwaggerUi` with `UseSwaggerUI(o => o.SwaggerEndpoint("/openapi/v1.json","v1"))`, or `Scalar.AspNetCore` with `MapScalarApiReference`, Development only |
| 2 | `using Microsoft.OpenApi.Models;` (and `Microsoft.OpenApi.Any`) | `using Microsoft.OpenApi;` plus `System.Text.Json.Nodes` |
| 3 | `new OpenApiString("x")`, `new OpenApiInteger(0)`, `new OpenApiObject{...}` | Plain values or `JsonNode`, e.g. `new JsonObject { ["summary"] = "Bracing" }`, `JsonValue.Create("asc")` |
| 4 | `schema.Nullable = true` / `if (schema.Nullable)` | Use the `JsonSchemaType.Null` flag on `schema.Type` |
| 5 | `new OpenApiSecurityScheme { Reference = new OpenApiReference { Id = "Bearer", Type = ReferenceType.SecurityScheme } }` | `new OpenApiSecuritySchemeReference("Bearer", document)` |
| 6 | `Dictionary<string, OpenApiSecurityScheme>` for `Components.SecuritySchemes` | `Dictionary<string, IOpenApiSecurityScheme>` |
| 7 | `operation.Security.Add(...)` (collection assumed non-null) | `operation.Security ??= [];` before `Add`. Likewise `operation.Responses ??= new OpenApiResponses;` |
| 8 | `new OpenApiSchema { Reference = new OpenApiReference{...} }` | `new OpenApiSchemaReference("Error", context.Document)`, with the schema from `context.GetOrCreateSchemaAsync` and `document.AddComponent` |
| 9 | Mutating `IOpenApiParameter` or `IOpenApiSchema` properties directly | Pattern-match to `OpenApiParameter` or `OpenApiSchema` first |
| 10 | `.WithOpenApi(op => { op.Summary = "..."; return op; })` | `.AddOpenApiOperationTransformer((op, ctx, ct) => { op.Summary = "..."; return Task.CompletedTask; })`, or `.WithSummary`, `.WithDescription`, `.WithTags` |
| 11 | Swashbuckle `[SwaggerOperation(Summary=...)]` and similar annotations | `[EndpointSummary]`, `[EndpointDescription]`, `[Tags]`, `[ExcludeFromDescription]`; `ProducesResponseType(..., Description = "...")` |
| 12 | Manual `if (string.IsNullOrEmpty(x.Name)) return Results.BadRequest(...)`, MiniValidation or FluentValidation filters for attribute rules | `builder.Services.AddValidation;` with DataAnnotations on records, classes or parameters. You get an automatic 400 ProblemDetails; opt out with `.DisableValidation` |
| 13 | Custom middleware that reshapes 400 validation JSON | `AddProblemDetails(o => o.CustomizeProblemDetails = ...)`, which validation uses through `IProblemDetailsService` |
| 14 | Old preview validation namespace (`Microsoft.AspNetCore.Http.Validation` (unverified)) | Namespace and package `Microsoft.Extensions.Validation` |
| 15 | `Microsoft.AspNetCore.JsonPatch` with `services.AddControllers.AddNewtonsoftJson` and `Microsoft.AspNetCore.JsonPatch.JsonPatchDocument<T>` | Package `Microsoft.AspNetCore.JsonPatch.SystemTextJson`, `using Microsoft.AspNetCore.JsonPatch.SystemTextJson;`, no Newtonsoft input formatter. Not for `dynamic` or `ExpandoObject` |
| 16 | Hand-rolled SSE (`ContentType = "text/event-stream"`, writing `data:` lines, flushing) | `TypedResults.ServerSentEvents(asyncEnumerable, eventType: "...")` or the `IAsyncEnumerable<SseItem<T>>` overload |
| 17 | `public partial class Program { }` added for `WebApplicationFactory<Program>` | Delete it; it is source-generated and an analyzer flags the explicit one |
| 18 | `new WebHostBuilder`, `WebHost.CreateDefaultBuilder`, `IWebHost` | `WebApplication.CreateBuilder(args)`, or `new HostBuilder.ConfigureWebHost(...)` (test pattern `host.GetTestServer`) |
| 19 | `IActionContextAccessor.ActionContext.ActionDescriptor` | `IHttpContextAccessor.HttpContext?.GetEndpoint?.Metadata.GetMetadata<ActionDescriptor>` |
| 20 | `ForwardedHeadersOptions.KnownNetworks.Add(new Microsoft.AspNetCore.HttpOverrides.IPNetwork(...))` | `KnownIPNetworks.Add(new System.Net.IPNetwork(IPAddress.Loopback, 8))` (unverified) |
| 21 | `services.AddRazorPages.AddRazorRuntimeCompilation` | Remove it; rely on build-time compilation in production and Hot Reload in development |
| 22 | `<IncludeOpenAPIAnalyzers>true</IncludeOpenAPIAnalyzers>` with `[ProducesResponseType]` kept in sync by hand | `Task<Results<Ok<T>, NotFound>>` with `TypedResults` (now also in controllers) |
| 23 | `Microsoft.Extensions.ApiDescription.Client`, `<OpenApiReference>`, `dotnet openapi` | NSwag (`dotnet tool run nswag`), Kiota (`dotnet tool install -g Microsoft.OpenApi.Kiota`, then `kiota generate`) or openapi-generator; commit the output |
| 24 | Cookie auth hack: `OnRedirectToLogin = ctx => { ctx.Response.StatusCode = 401; ... }` for APIs | Built in for detected API endpoints; use `.DisableCookieRedirect` for the rest |
| 25 | Blazor `PersistentComponentState.TryTakeFromJson` with a `RegisterOnPersisting` subscription | `[PersistentState] public T? Prop { get; set; }` |
| 26 | Blazor `<Router><NotFound>...</NotFound></Router>` | `<Router ... NotFoundPage="typeof(Pages.NotFound)">` with `NavigationManager.NotFound` |
| 27 | Blazor WASM environment from the `Blazor-Environment` header or `ASPNETCORE_ENVIRONMENT` in launchSettings | `<WasmApplicationEnvironmentName>Staging</WasmApplicationEnvironmentName>` |
| 28 | `<BlazorCacheBootResources>` | Delete it; it no longer has any effect |
| 29 | `System.Linq.Async` package with `SelectAwait` and similar | Built-in `System.Linq.AsyncEnumerable`; `Select(async (x, ct) => ...)` |
| 30 | `services.AddMvc.SetCompatibilityVersion(CompatibilityVersion.Latest)` | `services.AddMvc;` (a no-op since 3.0, obsolete since 6, **removed in 11**) |
| 31 | `app.UseConcurrencyLimiter` with `AddQueuePolicy` (obsolete, `ASP0025`) | `AddRateLimiter(o => o.AddConcurrencyLimiter("p", ...))`, `app.UseRateLimiter`, `.RequireRateLimiting("p")`. The old package is removed in 11 |
| 32 | `[Range]` on `int?` Minimal API parameters, trusting validation | Before 11 nullable value-type parameters aren't validated. Make them non-nullable or check manually |

---

## 3. GOTCHAS (obsoletions, breaking changes, doc traps)

### 3.1 ASPDEPR diagnostic IDs (all are compile-time warnings in .NET 10; the code still runs)

| ID | What | Fix |
| --- | --- | --- |
| `ASPDEPR002` | `WithOpenApi` (`OpenApiEndpointConventionBuilderExtensions.WithOpenApi*`), introduced in Preview 7 | `AddOpenApiOperationTransformer`. With Swashbuckle use `IOperationFilter`; with NSwag use `IOperationProcessor` |
| `ASPDEPR003` | Razor runtime compilation: `AddRazorRuntimeCompilation`, `MvcRazorRuntimeCompilationOptions`, `FileProviderRazorProjectItem`, `AssemblyPartExtensions` | Remove the calls and use Hot Reload |
| `ASPDEPR004` | `WebHostBuilder` (RC1) | `HostBuilder` or `WebApplicationBuilder` |
| `ASPDEPR005` | `Microsoft.AspNetCore.HttpOverrides.IPNetwork` and `ForwardedHeadersOptions.KnownNetworks` | `System.Net.IPNetwork` and `KnownIPNetworks` |
| `ASPDEPR006` | `IActionContextAccessor` and `ActionContextAccessor` (also a behavioral change) | `IHttpContextAccessor` with `GetEndpoint` |
| `ASPDEPR007` | MSBuild `IncludeOpenAPIAnalyzers=true` and the MVC API analyzers | Remove the property and use `TypedResults`, or `<NoWarn>$(NoWarn);ASPDEPR007</NoWarn>` |
| `ASPDEPR008` | `IWebHost` and `WebHost` | `HostBuilder` or `WebApplicationBuilder` |
| `ASPDEPR001` | **Not documented** in these sources. The ID list is marked work in progress and shows only 002 | — |
| (no ID) | `Microsoft.Extensions.ApiDescription.Client` package deprecated; build warnings | Use generator-specific tooling |
| `ASP0029` | Experimental `[ValidatableType]` or `[SkipValidation]` in plain class libraries (10 only) | `NoWarn`, pragma, or an embedded attribute |
| `ASP0025` | `ConcurrencyLimiter` middleware obsolete since 8 | Rate limiter |

Suppress a single site with `#pragma warning disable ASPDEPR002` … `restore`, or the whole project with `<NoWarn>`.

### 3.2 ASP.NET Core 10 breaking-change list

| Breaking change | Type |
| --- | --- |
| Cookie login redirects disabled for known API endpoints | Behavioral |
| `WithOpenApi` deprecated | Source incompatible |
| Exception diagnostics suppressed when `TryHandleAsync` returns true | Behavioral |
| `IActionContextAccessor` obsolete | Source incompatible and behavioral |
| `IncludeOpenAPIAnalyzers` deprecated | Source incompatible |
| `IPNetwork` and `KnownNetworks` obsolete | Source incompatible |
| `Microsoft.Extensions.ApiDescription.Client` deprecated | Source incompatible |
| Razor runtime compilation obsolete | Source incompatible |
| `WebHostBuilder`, `IWebHost` and `WebHost` obsolete | Source incompatible |

Other breaking items that only appear in the release notes:

| Breaking change |
| --- |
| Microsoft.OpenApi 2.0: transformer code breaks |
| Blazor WASM `HttpClient` streaming on by default |
| Blazor `<NotFound>` fragment no longer supported |
| JSON PipeReader exposes custom-converter bugs |

### 3.3 Behavioral traps on net10.0

- **The OpenAPI integer schema changed.** `int` and `long` show `pattern` instead of `type: integer` unless `NumberHandling = Strict`. Client generators may then produce `string`.
- **Transformers break even if you emit 3.0**, because the object model is v2.
- **Don't pull Microsoft.OpenApi 3.x into a net10.0 app.** ASP.NET Core 10 depends on 2.x, and libraries built against 2.x break binary-wise against 3.x.
- **Validation can be silently off.** Missing generated metadata throws nothing and logs nothing. Check four things:
  1. `AddValidation` is called in the assembly that declares the types.
  2. Root types that the generator can't discover from handler signatures have `[ValidatableType]`.
  3. Models live in `.cs` files.
  4. Types and properties are accessible.
- **Nullable value-type Minimal API parameters are not validated** before .NET 11.
- **Unknown JSON members are accepted** unless you set `UnmappedMemberHandling.Disallow`.
- **Minimal API validation (`AddValidation`) does not apply to MVC or Razor Pages**.
- **Telemetry for handled exceptions disappears** once your `IExceptionHandler` returns true. Use `SuppressDiagnosticsCallback = context => false` to restore it.
- **Cookie-authenticated SPAs and JS now get 401/403**, with the `Location` header still present, instead of 302.
- **Passkey sign-in skips `PreSignInCheck` in 10.** Lockout and confirmation are not enforced, so add your own checks.
- **Passkey RP ID comes from the Host header** unless `IdentityPasskeyOptions.ServerDomain` is set. Validate host headers and configure `AllowedHosts` when you use forwarded headers.
- **JSON Patch `ApplyTo` mutates the target** even when a later operation fails, and the library doesn't defend against patch abuse.
- **Blazor:**
  - `[PersistentState]` needs **public** properties.
  - A WASM `ReadAsStreamAsync` stream is async-only (`:120`).
  - Code that reads `blazor.boot.json` breaks (`:260`).
- **Kestrel servicing.** The HTTP/1.1 change that closes the connection when a request has both Content-Length and Transfer-Encoding "is also being shipped in servicing updates to earlier supported versions", so it can reach a net10.0 app through patches.

### 3.4 Doc traps (don't copy these verbatim)

| Trap | Use instead |
| --- | --- |
| The "conditionally apply security requirements" sample uses the **v1** pattern `new OpenApiSecurityScheme { Reference = new OpenApiReference { ... ReferenceType.SecurityScheme } }` | `new OpenApiSecuritySchemeReference("Bearer", document)`, as in the same doc set's 10.x sample (2.x is believed not to expose `Reference` (unverified)) |
| The "previous behavior (2.x)" example uses `Microsoft.OpenApi.Any`, `Microsoft.OpenApi.Models` and `OpenApiString`. That is really **1.x** code; the 10 release notes say 2.0 dropped `OpenApiAny` for `JsonNode` | Treat that example as 1.x code |
| `SuppressDiagnosticsCallback = context => false;` inside an object initializer (stray `;`, won't compile) | `new ExceptionHandlerOptions { SuppressDiagnosticsCallback = context => false }` |
| `new ForwardedHeadersOptions { KnownNetworks.Add(...) }` is invalid initializer syntax | Configure options, then call `options.KnownIPNetworks.Add(...)` |
| Preview-pinned versions such as `Version="10.0.0-preview.2.*"` and `--prerelease` | GA 10.0.x |
| `IApiEndpointMetadata` in the 10 release note | `IDisableCookieRedirectMetadata` and `IAllowCookieRedirectMetadata` |
| The release note says build-time YAML generation is "added in a future preview" | Not confirmed for GA; rely only on the runtime `.yaml` endpoint |

---

## 4. GUARDS — ASP.NET Core 11 only (must NOT appear in net10.0 code)

Rule of thumb: keep `<TargetFramework>net10.0</TargetFramework>` and every `Microsoft.AspNetCore.*` and `Microsoft.Extensions.*` package on **10.0.x**.

### 4.1 Validation and Minimal APIs

| 11-only feature (marker) | What it is | net10.0 alternative |
| --- | --- | --- |
| `AsyncValidationAttribute` (`IsValidAsync`), `IAsyncValidatableObject` (`ValidateAsync` returning `IAsyncEnumerable<ValidationResult>`) | Async DataAnnotations rules that `Microsoft.Extensions.Validation` and Blazor `DataAnnotationsValidator` await | Keep sync shape rules in `AddValidation` attributes. Do I/O checks in the handler or an `IEndpointFilter` and return `TypedResults.ValidationProblem(new Dictionary<string,string[]>{ ["Email"] = ["That email is already registered."] })`. No `.Result` sync-over-async in `IValidatableObject` |
| Built-in validation localization: `AddLocalization` + `AddValidation`, `ValidationOptions.LocalizerProvider`, `IValidationMessageFormatter`, `{Type}_{Member}_{Attr}_Error` keys | Validation messages localized automatically | Self-localizing attributes with `ErrorMessageResourceType` and `ErrorMessageResourceName` (unverified), or shape errors in `CustomizeProblemDetails` |
| `[ValidatableType]` and `[SkipValidation]` non-experimental, so no `ASP0029` | Attributes promoted to stable | In 10 they are experimental; suppress `ASP0029` or use the embedded attribute |
| Validation analyzers `ASP0033`–`ASP0038` | Report inaccessible or generated validatable types and `[ValidatableType]` without `AddValidation` | Manual checklist (3.3) |
| Nullable value-type parameter validation fix | `int?` parameters validated | Don't rely on it; check manually |
| Endpoint filters run when parameter binding fails (`StatusCode == 400` visible to filters) | Filters can rewrite binding-failure responses | In 10, filters don't run on binding failure. Handle it with exception handling, ProblemDetails or `RouteHandlerOptions.ThrowOnBadRequest` |
| C# union types (`public union U(int, string);`), `[JsonUnion]`, `JsonTypeInfoKind.Union` | C# 15 / .NET 11 unions in JSON bodies, SignalR, Blazor and OpenAPI `anyOf` | `[JsonPolymorphic]` and `[JsonDerivedType]` hierarchies (unverified) |
| `[ShortCircuit]` / `[ShortCircuit(404)]` **attribute** on controllers, actions or lambdas | Attribute form of short-circuiting | The **`.ShortCircuit` endpoint convention** (exists today), e.g. `app.MapGet("/health",  => "Healthy").ShortCircuit;` |

### 4.2 OpenAPI

| 11-only feature (marker) | What it is | net10.0 alternative |
| --- | --- | --- |
| OpenAPI **3.2 default**; `OpenApiSpecVersion.OpenApi3_2` | 11 defaults to 3.2 (Preview 6) | 10 defaults to 3.1. Only `OpenApi3_0` and `OpenApi3_1` exist; don't write `OpenApi3_2` |
| **Microsoft.OpenApi 3.x** (3.3.1) object model; `upgrade-guide-3`; reshaped `OpenApiReference`; `ParseNode` removed | New transformer surface | Code against Microsoft.OpenApi **2.x** (section 1.4.1) |
| HTTP `QUERY` operations, `x-oai-additionalOperations` | QUERY described in documents | In 10 QUERY and other unknown methods are **excluded** |
| SSE `itemSchema` for `text/event-stream` | Per-event schema in 3.2 | Not generated; document it with a transformer if needed |
| `[Obsolete]` → `deprecated: true` automatically | Obsolete propagates to operations and schemas | `.AddOpenApiOperationTransformer((op, ctx, ct) => { op.Deprecated = true; return Task.CompletedTask; })` |
| `FileContentResult`, `FileStreamResult`, `FileContentHttpResult` and `FileStreamHttpResult` mapped to `type: string, format: binary`; `.Produces<FileContentHttpResult>(...)` | File results get the binary schema | In 10 use `Stream` as `TResponse` for binary, `string` for text; `byte[]` gives `format: byte` |
| Multiple `Produces` / `[ProducesResponseType]` per status code preserved | Several content types per status | In 10 only **one per status code survives**; the rest are silently overwritten |
| Non-body enum parameters keep C# names; array component IDs like `stringArray` | Schema fidelity | 10 behavior differs; don't assert those names |
| `<OpenApiGenerationEnvironment>` MSBuild property | Choose the environment for build-time generation | Set `ASPNETCORE_ENVIRONMENT` before `dotnet build` |
| Server URL without a trailing slash when PathBase is empty | Output change | 10 emits `https://example.com/`, with the slash |
| `Microsoft.AspNetCore.Grpc.Swagger` deprecated | Package deprecation | Usable in 10, but don't plan around it |

### 4.3 Observability, HTTP and Kestrel

| 11-only feature (marker) | What it is | net10.0 alternative |
| --- | --- | --- |
| **Native OTel tracing**: `.AddSource("Microsoft.AspNetCore")` with semconv tags on by default; `SuppressActivityOpenTelemetryData` defaults to `false` | Framework activity carries `http.request.method`, `url.path` and other semconv tags | Package **`OpenTelemetry.Instrumentation.AspNetCore`** with `builder.Services.AddOpenTelemetry.WithTracing(t => t.AddAspNetCoreInstrumentation)` **[method name uncited]**. In 10 the switch defaults to `true` |
| `http.route` with resolved conventional values; `error.type` on `http.server.request.duration` for 5xx | Telemetry shape | Don't build dashboards that assume these on 10 |
| **Zstandard**: `ZstandardCompressionProviderOptions`, `ZstandardCompressionOptions` for response compression and request decompression | zstd enabled by default in 11 | Keep the existing response-compression providers (Brotli and Gzip (unverified)); don't reference the zstd types |
| Response compression always emits `Vary: Accept-Encoding` | Cache-correctness change | In 10 only compressed responses get `Vary`; add it yourself behind CDNs |
| `IOutputCachePolicyProvider` (`GetBasePolicies`, `GetPolicyAsync`) | Dynamic output-cache policies | Named policies registered in `AddOutputCache` (unverified) |
| `ITlsConnectionFeature.TryGetChannelBindingBytes`; `HttpSysOptions.HttpAuthenticationHardeningLevel` (`Legacy`, `Medium`, `Strict`) | TLS channel-binding token access | Not available |
| `ITlsHandshakeFeature.Exception`; `ListenOptions.UseTlsClientHelloListener` | TLS handshake diagnostics | On 10 use `HttpsConnectionAdapterOptions.TlsClientHelloBytesCallback`, which 11 obsoletes |
| Negotiate uses the TLS CBT | Automatic in 11 | — |
| Accurate `Retry-After` from `FixedWindowRateLimiter`; token-bucket and chained-limiter fixes | 11 fixes | In 10, validate the `RetryAfter` metadata you emit |
| Kestrel: trailer-header timeouts, strict HTTP/2 and HTTP/3 connection headers, early HTTP/3 processing, non-throwing HTTP/1.1 parser | Behavior and performance | Don't assume them on 10 |
| `ConcurrencyLimiter` **removed** | The 10.x package still works on net10.0 but is obsolete | Migrate to `AddRateLimiter` with `AddConcurrencyLimiter` now |
| Runtime-async in the shared framework | Internal codegen change | — |

### 4.4 Security and Identity

| 11-only feature (marker) | What it is | net10.0 alternative |
| --- | --- | --- |
| **Automatic CSRF protection middleware** (`Sec-Fetch-Site` and `Origin` checks, injected by `WebApplication.CreateBuilder`) | Default CSRF defense | `AddAntiforgery` with `app.UseAntiforgery`, which is required in Blazor Web Apps on 10; MVC `[ValidateAntiForgeryToken]` and `[AutoValidateAntiforgeryToken]` |
| Passkey sign-in enforces lockout and confirmation | Security fix | **Enforce it yourself** on 10 (see 1.6) |
| Passkey display name inferred from AAGUID (`PasskeyAuthenticators` dictionary) | Friendlier passkey names | Prompt the user and store `UserPasskeyInfo.Name` with `AddOrUpdatePasskeyAsync` |
| Identity uses `TimeProvider` (e.g. `FakeTimeProvider` in tests) | Testable time | Not honored by Identity on 10 |
| `AuthorizationPolicy.CombineAsync(IAuthorizationPolicyProvider, IEnumerable<object>)`; `IAuthorizationRequirementData` on hubs, MVC and `AuthorizeView` | Consistent authorization metadata | Use named policies, `[Authorize(Policy = "...")]` |
| `Microsoft.AspNetCore.Authentication.DeviceBoundSessions` (`AddDeviceBoundSession`) | Experimental DBSC | Not available |
| `dotnet user-jwts create --file app.cs` | File-based apps | Project-based `dotnet user-jwts create` |
| OIDC validates `auth_time` when `max_age` is sent | Security fix | Validate `auth_time` yourself if you rely on `max_age` |
| EF Identity external-login keys compared ordinally | Security fix | On 10 the DB collation decides, so case and trailing-space variants can match |
| SqlClient 7.x needs `Microsoft.Data.SqlClient.Extensions.Azure` for Entra ID | Dependency change | 10 ships SqlClient 5.x with Entra built in |
| WSL dev-cert auto-trust | Tooling | — |

### 4.5 SignalR

| 11-only feature (marker) | What it is | net10.0 alternative |
| --- | --- | --- |
| Hub options `EnableAuthenticationRefresh`, `CloseOnAuthenticationExpiration`, `OnAuthenticationRefresh`, and the `/refresh` endpoint | Server-side auth refresh | Reconnect with a fresh token from `accessTokenFactory` |
| TS client `withAuthenticationRefresh`, `refreshAuthentication`, `onAuthenticationRefreshed` | Client-side auth refresh | Same as above |
| Cancelling **non-streaming** `InvokeAsync` from the client (token reaches the hub) | Client cancellation | Only streaming invocations can be cancelled in 10 |

### 4.6 Templates and tooling

| 11-only feature (marker) | What it is | net10.0 alternative |
| --- | --- | --- |
| Bundled `dotnet new mcpserver` | MCP server template in the SDK | Install `Microsoft.McpServer.ProjectTemplates` first |
| `blazorwebworker`, `blazor-wasm-servicedefaults` templates | New templates | Not in the 10 SDK |

### 4.7 Blazor (all 11-only)

| 11-only feature (marker) | net10.0 alternative |
| --- | --- |
| `DisplayName<T>` component | Hardcode the label |
| `<BasePath />` | `<base href>` |
| `NavigationOptions.RelativeToCurrentUri` and `NavLink RelativeToCurrentUri` | Build URIs manually |
| `ITempData` and `[SupplyParameterFromTempData]` | — |
| `[SupplyParameterFromSession]` | — |
| `Virtualize` variable heights and scroll-to-item | — |
| `Microsoft.AspNetCore.Components.Gateway` dev server | 10 uses `...WebAssembly.DevServer` |
| Server-triggered circuit pause; `Microsoft.AspNetCore.Components.Server.AutoPause` (`AddAutoPause`) | — |
| QuickGrid URL pagination and sorting, `OnRowClick` (QuickGrid renders links in 11) | — |
| `GetUriWithFragment` | — |
| `EnvironmentView` | Inject the host environment and branch |
| MathML namespace | — |
| `BL0010` analyzer | — |
| `IComponentPropertyActivator` | — |
| `ServerComponentsEndpointOptions.ConfigureConnection` | — |
| `IHostedService` in WebAssembly | — |
| `WithBrowserOptions` | `Blazor.start` JS options |
| Env vars in WASM `IConfiguration` by default | Add `builder.Configuration.AddEnvironmentVariables;` yourself |
| Static SSR client-side validation | — |
| Async form validation: `EditContext.RegisterAsyncFieldValidator`, `ValidationRequestedEventArgs.AddAsyncValidator`, `IsValidationPending` | — |
| `CacheView` | — |
| Circuits updating after auth refresh | — |
| Experimental Blazor AI components | — |
| `app.UseAntiforgery` optional | Keep the call on 10 |
| Enhanced nav no longer preloads (11); custom event name collision now throws (11) | Don't rely on either |
| Obsolete Blazor APIs **removed** in 11 | Still compile on 10 but avoid them |

---

## 5. Names checked against the 10.0.15 reference assemblies

Found on net10.0 (via `api-exists.cs`): `IDisableCookieRedirectMetadata`, `IAllowCookieRedirectMetadata`,
`DisableCookieRedirect<T>()` / `AllowCookieRedirect<T>()` (on `IEndpointConventionBuilder`), `DisableValidation<T>()`,
`AddOpenApiOperationTransformer<T>()`, `ShortCircuit()`, `ServerSentEventsResult<T>`, `ExceptionHandlerOptions.SuppressDiagnosticsCallback`,
`IdentityPasskeyOptions`, `SignInManager<T>.PasskeySignInAsync`, `KnownIPNetworks`.

Not found on net10.0: `AsyncValidationAttribute`, `IAsyncValidatableObject`, `ShortCircuitAttribute`, `OpenApiSpecVersion.OpenApi3_2`.

Runtime-checked in TestServer (`tests/runtime/aspnetcore10`): YAML route, OpenAPI 3.1 JSON with bearer requirement,
`AddValidation()` 400 problem details, endpoint-filter async rules, `TypedResults.ServerSentEvents` stream format.
