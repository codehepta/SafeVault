# EF Core 10 reference (loaded on demand by the efcore-10 skill)

Distilled from Microsoft's official docs (dotnet/EntityFramework.Docs, November 2026):
- What's new in EF Core 10: https://learn.microsoft.com/ef/core/what-is-new/ef-core-10.0/whatsnew
- EF Core 10 breaking changes: https://learn.microsoft.com/ef/core/what-is-new/ef-core-10.0/breaking-changes
- What's new in EF Core 11 (for the guards): https://learn.microsoft.com/ef/core/what-is-new/ef-core-11.0/whatsnew

Items marked "verified" in SKILL.md were reproduced on EF Core 10.0.x + SQLite by `tests/runtime/efcore10`.
Everything else comes from the docs; check provider-specific items (SQL Server 2025, Cosmos) on your provider.

## 1. FACTS (EF Core 10)

### 1.1 LINQ `LeftJoin` / `RightJoin` (.NET 10 operators, translated by EF10)

- .NET 10 adds `LeftJoin` and `RightJoin` on both `System.Linq.Enumerable` and `System.Linq.Queryable`.
- EF10 recognizes them and translates them to `LEFT JOIN` and `RIGHT JOIN`.
- C# query syntax (`from ... join ...`) cannot express these operators.
- Code:

```csharp
var query = context.Students
    .LeftJoin(
        context.Departments,
        student => student.DepartmentID,
        department => department.ID,
        (student, department) => new
        {
            student.FirstName,
            student.LastName,
            Department = department.Name ?? "[NONE]"
        });
// RightJoin has the same shape and keeps every row from the second (inner) sequence -> RIGHT JOIN
```

- Always pass a **result selector** on net10.0. The overloads that return tuples (no selector) and the `IEqualityComparer` overloads are listed under .NET 11 "LINQ join improvements". They do not exist in .NET 10. All .NET 10 and EF10 examples use a selector.
- Providers: these are relational translations. Azure Cosmos DB does not support cross-document joins.

### 1.2 `ExecuteUpdateAsync` takes a regular (non-expression) lambda

- In EF10, the setters argument changed from `Expression<Func<...>>` to `Func<...>`. Code that declares `Expression<Func<SetPropertyCalls<T>, SetPropertyCalls<T>>>` variables or builds expression trees **no longer compiles**.
- Dynamic setters:

```csharp
await context.Blogs.ExecuteUpdateAsync(s =>
{
    s.SetProperty(b => b.Views, 8);
    if (nameChanged)
    {
        s.SetProperty(b => b.Name, "foo");
    }
});
```

- The chained single-expression form still appears in the docs and still works: `setters => setters.SetProperty(b => b.IsVisible, false).SetProperty(b => b.Rating, 0)`.
- Limitations:
  - `SetProperty` cannot reference navigations. Project with `Select` first, then call ExecuteUpdate.
  - Relational providers only, so not Cosmos.
  - Each call is its own round trip; calls are not batched (`:208`).
- **ExecuteUpdate on JSON columns (new in EF10):** this requires the type to be mapped as a **complex type**. It does not work with owned entities.

```csharp
await context.Blogs.ExecuteUpdateAsync(s =>
    s.SetProperty(b => b.Details.Views, b => b.Details.Views + 1));
```

  On SQL Server 2025 this generates `[Details].modify('$.Views', JSON_VALUE(... RETURNING int) + 1)`. Older SQL Server versions are supported through `nvarchar(max)`. For other databases, check the provider's own docs.

### 1.3 Named query filters

- Before EF10, a second unnamed `HasQueryFilter` call **overwrites** the first.
- EF10 adds named filters:

```csharp
modelBuilder.Entity<Blog>()
    .HasQueryFilter("SoftDeletionFilter", b => !b.IsDeleted)
    .HasQueryFilter("TenantFilter", b => b.TenantId == tenantId);

var allBlogs = await context.Blogs.IgnoreQueryFilters(["SoftDeletionFilter"]).ToListAsync(); // NamedFilters.cs:55
```

- `IgnoreQueryFilters()` with no arguments disables **all** filters.
- Existing limitations still apply:
  - Filters can be defined only on the **root** entity type of an inheritance hierarchy.
  - EF does not detect filter cycles.
  - A filter combined with a required navigation can silently drop parents through an INNER JOIN (`:99-136`).

### 1.4 Complex types (EF10 is the main release; prefer them over owned types)

- Complex types are **not discovered by convention**. Use `[ComplexType]` or `ComplexProperty(...)`.
- Table splitting: `b.ComplexProperty(c => c.ShippingAddress);`. Nested properties get full-path column names, for example `Contact_HomePhone_Number`.
- **Optional (new in EF10):** declare the property as nullable, `public Address? BillingAddress { get; set; }`. The type then needs **at least one required property**.
  - Docs workaround (**version not annotated; the sample targets net11.0, so verify on EF10**): `.ComplexProperty(p => p.Location, b => b.HasDiscriminator())`.
- **JSON mapping (new in EF10):** `b.ComplexProperty(c => c.ShippingAddress, c => c.ToJson());`.
  - SQL Server 2025 and Azure SQL use the native `json` type. Other databases and older SQL Server versions use a text column. Override with `HasColumnType`.
  - JSON mapping allows collections inside the mapped type.
- **Structs (new in EF10):** `struct` / `record struct` complex types are supported. **Collections of structs are not supported**.
- **Collections (new in EF10):** on relational databases they must be mapped to JSON:

```csharp
modelBuilder.Entity<Distributor>()
    .ComplexCollection(d => d.ShippingCenters, b => b.ToJson());
```

- Facets (the EF10 way; there is no lambda chaining in EF10):

```csharp
modelBuilder.Entity<Order>().ComplexProperty(o => o.ShippingAddress, b =>
{
    b.Property(a => a.Line1).HasColumnName("ShipsToStreet").HasMaxLength(100);
});
```

- Why complex types instead of owned types:
  - Value semantics: the same instance can be assigned to two properties (with owned types the save throws).
  - LINQ compares complex values by content, not by identity.
  - ExecuteUpdate is supported.
  - The docs advise users of owned types to switch.
- Limitations:
  - No navigations.
  - No separate table.
  - No `DbSet` of a complex type.
  - Collections require JSON.
  - No collections of value types.
  - An optional complex type needs a required property.
- **Cosmos in EF10:** complex types arrive in Cosmos only in EF11. On EF10 Cosmos, keep **owned types**, which are embedded by default.

### 1.5 SQL Server / Azure SQL: `json` data type

- EF10 uses `json` by default with `UseAzureSql(...)` or `UseCompatibilityLevel(170)` or higher. This applies to primitive collections, complex types and owned JSON.
- Queries use `JSON_VALUE(... RETURNING int)`.
- Existing `nvarchar(max)` JSON columns are **altered to `json` by the next migration**.
- Opt out:

```csharp
optionsBuilder.UseAzureSql("<cs>", o => o.UseCompatibilityLevel(160));
modelBuilder.Entity<Blog>().PrimitiveCollection(b => b.Tags).HasColumnType("nvarchar(max)");
```

- With `UseSqlServer` in EF10, the default compatibility level is **150** (SQL Server 2019), so `json` is not used unless you set it.
- `UseAzureSql` / `UseAzureSynapse` exist since EF9. Setting the compatibility level: `optionsBuilder.UseSqlServer("<cs>", o => o.UseCompatibilityLevel(170));`.

### 1.6 SQL Server vector search (`SqlVector<float>`, `VectorDistance`)

- Supported on Azure SQL Database and SQL Server 2025. The provider page says "only supported with SQL Server 2025 and above".

```csharp
[Column(TypeName = "vector(1536)")]
public SqlVector<float> Embedding { get; set; }
// or: modelBuilder.Entity<Blog>().Property(b => b.Embedding).HasColumnType("vector(1536)");  (vector-search.md:43-45)

Embedding = new SqlVector<float>(embedding)

var top = await context.Blogs
    .OrderBy(b => EF.Functions.VectorDistance("cosine", b.Embedding, sqlVector))
    .Take(3)
    .ToListAsync();                                                              // vector-search.md:77-81
```

- `VectorDistance` computes an **exact** distance with a full scan.
- Remove the old `EFCore.SqlServer.VectorSearch` extension package when you upgrade.
- In EF10, vector columns **are loaded** in every entity query. Only EF11 stops loading them. On EF10, project explicitly when you don't need the vector.

### 1.7 Full-text search

- **SQL Server, EF10:**
  - Predicates only: `EF.Functions.FreeText(a.Contents, "veggies")` and `EF.Functions.Contains(a.Contents, "veggies")`.
  - Create the catalog and index **through raw SQL in a migration** (`:61-87`):

```csharp
migrationBuilder.Sql("CREATE FULLTEXT CATALOG ftCatalog AS DEFAULT;", suppressTransaction: true);
migrationBuilder.Sql("CREATE FULLTEXT INDEX ON Articles(Contents) KEY INDEX PK_Articles;", suppressTransaction: true);
```

- **Azure Cosmos DB, EF10 (new)**:

```csharp
b.Property(x => x.Contents).EnableFullTextSearch();          // optional language: EnableFullTextSearch("de-DE")
b.HasIndex(x => x.Contents).IsFullTextIndex();               // recommended, not mandatory (cosmos/full-text-search.md:44)
b.HasDefaultFullTextLanguage("de-DE");                       // container default (:68)
await context.Blogs.Where(x => EF.Functions.FullTextContains(x.Contents, "cosmos")).ToListAsync();
// Also: FullTextContainsAll, FullTextContainsAny, FullTextScore
```

  - `FullTextScore` works **only inside `OrderBy`**.
  - Hybrid search: `OrderBy(x => EF.Functions.Rrf(EF.Functions.FullTextScore(x.Contents, "database"), EF.Functions.VectorDistance(x.Vector, myVector)))`. A weighted overload `Rrf(new[]{...}, weights: new[]{1,2})` also exists.

### 1.8 Parameterized collections (`Contains` over a local list)

- EF10 default: one scalar parameter per value, `IN (@ids1, @ids2, @ids3)`, **padded** to reduce the number of distinct SQL texts. For example, 8 values become 10 parameters, with the last value repeated.
  - EF8 and EF9 used one JSON parameter with `OPENJSON`. Versions before EF8 inlined constants.
- Global control:

```csharp
optionsBuilder.UseSqlServer("<cs>", o => o.UseParameterizedCollectionMode(ParameterTranslationMode.Constant));
// Modes: MultipleParameters (EF10 default) | Constant (inline; pre-EF8) | Parameter (single JSON param; EF8-9)
```

- Per query:

```csharp
.Where(b => EF.Constant(ids).Contains(b.Id))            // inline constants
.Where(b => EF.Parameter(ids).Contains(b.Id))           // single JSON parameter (OPENJSON)
.Where(b => EF.MultipleParameters(ids).Contains(b.Id))  // force EF10 default if changed globally
```

- `EF.Constant()` and `EF.Parameter()` throw inside compiled queries (`EF.CompileQuery`) since EF9.

### 1.9 Logging, redaction, security

- EF10 **redacts inlined constants** in logged SQL and replaces them with `?`, for example `IN (?, ?)`. The executed SQL is unchanged. `EnableSensitiveDataLogging()` restores full logging.
- A new analyzer warns about **string concatenation inside raw-SQL methods**, for example `FromSqlRaw("..." + x + "...")`. Suppress it only for trusted or sanitized input. The docs give no diagnostic ID.
- SQL parameter names are simpler: `@city` instead of `@__city_0`.
- Custom `IRelationalCommandDiagnosticsLogger` implementations get a new `logCommandText` parameter.

### 1.10 Azure Cosmos DB (EF10)

- **Vector search is out of preview**, with renamed APIs:

```csharp
b.Property(b => b.Vector).IsVectorProperty(DistanceFunction.Cosine, dimensions: 1536);
b.HasIndex(x => x.Vector).IsVectorIndex(VectorIndexType.Flat);
.OrderBy(s => EF.Functions.VectorDistance(s.Vector, anotherVector)).Take(5)
```

  - EF9 called it `IsVector(...)`.
  - EF can create containers with vector properties on **owned references**. Containers with vectors on **owned collections** must be created by other means.
- Full-text search and `Rrf` hybrid search: see 1.7.
- Model evolution: adding a required property no longer breaks materialization of old documents. EF supplies the default value.
- Queries now use the ExecutionStrategy, so they are retried.
- Database triggers (new in EF10): `entity.HasTrigger("PreInsertTrigger", TriggerType.Pre, TriggerOperation.Create);`.
- Pagination: `ToPageAsync(pageSize, continuationToken)` returns `CosmosPage<T>`. It is still **experimental** and raises **EF9102**.
- Undefined handling: `EF.Functions.IsDefined(x)` and `EF.Functions.CoalesceUndefined(x, y)`, both available since EF9.
- Sync I/O throws by default since EF9. There is an opt-in, `ConfigureWarnings(w => w.Ignore(CosmosEventId.SyncNotSupported))`, but EF11 removes it. **Always use async.**

### 1.11 Other EF10 items

- **Named default constraints (SQL Server)**:

```csharp
.Property(b => b.Created).HasDefaultValueSql("getdate()", "DF_Blog_Created");
.Property(b => b.Rating).HasDefaultValue(3, "DF_Blog_Rating");                 // .../DefaultValue.cs:18-20
modelBuilder.UseNamedDefaultConstraints();   // the next migration renames EVERY default constraint
```

- **SQLite AUTOINCREMENT** can now be configured, including on properties with value converters:
  - `.Property(b => b.Id).HasConversion<int>().UseAutoincrement();`
  - Disable it with `.Metadata.SetValueGenerationStrategy(SqliteValueGenerationStrategy.None)`.
- **New translations**:
  - `DateOnly.ToDateTime()`
  - `DateOnly.DayNumber` and DayNumber subtraction, on SQL Server and SQLite
  - `Microsecond` / `Nanosecond`
  - `COALESCE` emitted as `ISNULL` on SQL Server
  - SQLite `MAX` / `MIN` / `ORDER BY` over `decimal` (`ef_max` / `ef_min`)
- **Split queries** now order consistently. This fixes possible wrong data with `Take` plus `Include`.
- **`DefaultIfEmpty` translation fixes**.
- **Migrations:** each migration again gets its own transaction. The EF9 single-transaction behavior was reverted.
- **NativeAOT and precompiled queries** remain "highly experimental". They require `<InterceptorsNamespaces>$(InterceptorsNamespaces);Microsoft.EntityFrameworkCore.GeneratedInterceptors</InterceptorsNamespaces>` (`:33-37`) and `Microsoft.EntityFrameworkCore.Tasks`. On EF10, use version 10.0.x, not the 9.0.0 shown at `:41`.
- **PostgreSQL (Npgsql):** these Microsoft docs do not cover what Npgsql supports in EF10. The EF docs defer to "the documentation for your EF provider". Verify Npgsql 10.x support separately.

---

## 2. LEGACY (EF6–9 habits) → EF10

| Legacy pattern a model may emit | EF10 replacement |
| --- | --- | --- |
| Left join with `GroupJoin` + `SelectMany` + `DefaultIfEmpty` | `LeftJoin(inner, outerKey, innerKey, (o, i) => ...)`. The old pattern still works and got bug fixes in EF10, but it is verbose. Query syntax still needs the old pattern. |
| Right join by swapping sides of a GroupJoin | `RightJoin(...)` translates to `RIGHT JOIN` |
| Building `Expression<Func<SetPropertyCalls<T>,SetPropertyCalls<T>>>` for dynamic ExecuteUpdate | Statement lambda `s => { s.SetProperty(...); if (x) s.SetProperty(...); }`. The old form **does not compile**. |
| Combined filter `HasQueryFilter(b => !b.IsDeleted && b.TenantId == t)`, or two unnamed `HasQueryFilter` calls (the second overwrites the first) | `HasQueryFilter("SoftDeletionFilter", ...)` plus `HasQueryFilter("TenantFilter", ...)`, then `IgnoreQueryFilters(["SoftDeletionFilter"])` |
| `OwnsOne(x => x.A, b => b.ToJson())` / `OwnsMany(..., b => b.ToJson())` (relational) | `ComplexProperty(x => x.A, b => b.ToJson())` / `ComplexCollection(x => x.Items, b => b.ToJson())` |
| `OwnsOne` used for table splitting of value objects | `ComplexProperty(c => c.Address)` (optional: `Address?`, needs one required property) |
| ExecuteUpdate on owned JSON types (does not work) | Map them as complex types; then `SetProperty(b => b.Details.Views, ...)` works |
| Comparing owned types in LINQ (identity comparison) | Complex types compare by value: `o.ShippingAddress == o.BillingAddress` |
| `EFCore.SqlServer.VectorSearch` package / `float[]` with custom SQL | `SqlVector<float>` with `vector(N)` column type, plus `EF.Functions.VectorDistance("cosine", col, v)` |
| Cosmos `IsVector(DistanceFunction.Cosine, dimensions)` (EF9 preview) | `IsVectorProperty(...)` and `HasIndex(...).IsVectorIndex(VectorIndexType.Flat)` |
| `TranslateParameterizedCollectionsToConstants()` (EF9 option) | `UseParameterizedCollectionMode(ParameterTranslationMode.Constant)`, or per query `EF.Constant` / `EF.Parameter` / `EF.MultipleParameters` |
| Expecting `OPENJSON(@__ids_0)` in SQL for `ids.Contains(x)` | EF10 emits `IN (@ids1, @ids2, ...)`, padded |
| SQL snapshot tests or interceptors that expect `@__city_0` | Expect `@city` |
| Log parsing that expects inlined constant values | EF10 logs `?` unless `EnableSensitiveDataLogging()` |
| Default constraint names set through raw SQL in migrations | `HasDefaultValueSql(sql, "DF_name")` / `HasDefaultValue(v, "DF_name")` / `UseNamedDefaultConstraints()` |
| Cosmos full-text search through raw SQL | `EnableFullTextSearch()`, `IsFullTextIndex()`, `EF.Functions.FullTextContains/All/Any/Score`, `Rrf` |
| Cosmos dance for a new required property (optional, backfill, then required) | Not needed. EF10 materializes the default value. |
| Relying on EF9 "all migrations in one transaction" | Back to one transaction per migration |
| `dotnet ef ...` on a project with `<TargetFrameworks>` without `--framework` | Add `--framework net10.0` |
| Direct reference to the `System.Linq.Async` package | Remove it (or use v7.0.0). .NET 10 ships `System.Linq.AsyncEnumerable` in the BCL, and the old package causes ambiguity errors. Use `<ExcludeAssets>compile</ExcludeAssets>` if it comes in transitively. |
| `UseSqlServer` against Azure SQL | `UseAzureSql(...)` (EF9+). Note that it switches JSON columns to `json` in EF10. |

---

## 3. GOTCHAS (EF Core 10)

### 3.1 Breaking changes EF9 → EF10

**High impact (Microsoft.Data.Sqlite 10)**

| Change | Mitigation |
| --- | --- | --- |
| `GetDateTimeOffset` on text without an offset now **assumes UTC** (it used to assume local time) | Adjust the code. Last resort: `AppContext.SetSwitch("Microsoft.Data.Sqlite.Pre10TimeZoneHandling", isEnabled: true);` |
| Writing `DateTimeOffset` to a REAL column now **converts to UTC** | Same switch |
| `GetDateTime` on text with an offset now returns **UTC with `DateTimeKind.Utc`** | Same switch |

**Medium impact**

| Change | Mitigation |
| --- | --- | --- |
| EF tools need `--framework` for multi-targeted projects. Without it: "The project targets multiple frameworks. Use the --framework option..." | `dotnet ef migrations add X --framework net10.0` |

**Low impact**

| Change | Mitigation |
| --- | --- | --- |
| SqlClient 6.1.6 pulls in `Microsoft.Identity.Client.Broker`, which inflates publish size | If you don't use Entra ID, reference Microsoft.Data.SqlClient 7.1.x explicitly. SqlClient 7+ moves Entra auth to `Microsoft.Data.SqlClient.Extensions.Azure`. |
| EF injects `Application Name` into the connection string. Mixing EF with Dapper/ADO.NET inside `TransactionScope` can then escalate to a distributed transaction (two connection pools). | Set `Application Name` yourself in the connection string |
| `json` type by default on Azure SQL and on compatibility level 170 or higher. The next migration ALTERs `nvarchar(max)` to `json`. `DISTINCT` over JSON arrays fails. | `UseCompatibilityLevel(160)` or `HasColumnType("nvarchar(max)")` |
| Parameterized collections use multiple parameters. Workloads tuned for OPENJSON may regress. | `UseParameterizedCollectionMode(...)`, `EF.Constant` / `EF.Parameter` |
| `ExecuteUpdate` setters are `Func<...>`, not an expression tree | Use a statement lambda |
| Complex type column names are **uniquified** with a numeric suffix (they used to share a column silently) | Use `ComplexProperty(c => c.X, p => p.Property(a => a.Street).HasColumnName("Street"))` to share deliberately |
| Nested complex type columns use the full path (`Complex_NestedComplex_Property`) | Pin the old names with `.ComplexProperty(e => e.Complex).ComplexProperty(o => o.NestedComplex).Property(c => c.Property).HasColumnName("NestedComplex_Property")` |
| `IDiscriminatorPropertySetConvention.ProcessDiscriminatorPropertySet` now takes `IConventionTypeBaseBuilder` | Update custom conventions |
| `IRelationalCommandDiagnosticsLogger` methods take a new `string logCommandText` parameter | Update implementations |
| Parameter names are simplified (`@city`) | Update SQL snapshot tests and parsers. Expect a one-time **plan recompilation spike** after deploying. |

### 3.2 Behavior that EF10 still has (fixed or changed only in EF11), so code for it on EF10

- **Split queries can silently return empty child collections** when data changes between the split statements. EF11 throws `DbQueryConcurrencyException` instead. On EF10, run the query in a serializable or snapshot transaction, or use `AsSingleQuery()`. **Do not catch `DbQueryConcurrencyException` on EF10**; the type is new in EF11.
- **Assigning one owned instance to two navigations** silently saves duplicated or missing values, or fails with an unrelated FK error. Copy the instance, or use complex types.
- **Complex type bugs listed as fixed only in EF11**. **[unverified]** Some may be fixed in 10.0.x servicing releases. Test these on EF10:
  - nested complex comparison ignores nested properties (#37391)
  - ExecuteUpdate assignment of a complex type with nested properties (#37395)
  - two classes with the same nullable complex properties cause an NRE (#37335)
  - JSON complex property in TPH marked non-nullable (#37404)
  - `ReloadAsync` with a null optional complex property (#37559)
  - TPT plus ComplexProperty (#35392)
  - entity mapped to both a table and a view (#34706)
  - extra columns with closures in projections (#37551)
- **Complex types and JSON columns are not supported on TPT/TPC entity types** in EF10. EF11 added support. On EF10, use TPH for hierarchies that contain complex types.
- **`SqlVector<T>` properties are loaded on every entity query** (they are excluded only from EF11 on). Project explicitly to avoid moving the data.
- **SQL Server compatibility level defaults to 150 with `UseSqlServer`**. On SQL Server 2022 or later, set `o.UseCompatibilityLevel(160)` to get the `GREATEST`/`LEAST` translations for `Math.Max`/`Math.Min`, and 170 for `json`.
- **Cosmos on EF10:**
  - Unmapped JSON properties **are preserved** through the `__jObject` shadow property.
  - The discriminator's **model** property name is `$type`: `EF.Property<string>(e, "$type")`. EF11 renames it to `Discriminator`.
  - Composite-key `id` values escape `/ \ ? #` as `^2F ^5C ^3F ^23`.
  - Empty owned collections materialize as `null`.
  - Floating-point results materialized into `int`/`decimal` are **rounded**, so 0.75 becomes 1.
  - A single-property projection over an undefined path silently **drops rows**. A multi-property projection throws "Nullable object must have a value". Guard with `EF.Functions.IsDefined` or `EF.Functions.CoalesceUndefined`.
  - No ExecuteUpdate/ExecuteDelete.
  - No migrations, and no cross-document joins or Includes.
  - EF10 saving is **not** transactional-batch based; that arrives in EF11. `limitations.md:14` at HEAD describes EF11 behavior.
- **Migrations:**
  - The model snapshot does **not** record the latest migration ID, so divergent branches can merge without a conflict. Watch for this manually.
  - `Migrate()` with no migrations only logs; EF11 throws.
  - Scaffolded migration classes use the plain migration name, for example `AddBlog`.
  - `EFOptimizeContext` is still a valid MSBuild property; EF11 removes it.
  - `Microsoft.EntityFrameworkCore.Tools` / `.Tasks` still depend transitively on `.Design`.
- EF10's `dotnet ef` may write status and log lines to stdout; EF11 moves all of them to stderr. When scripting, use `dotnet ef migrations script -o file.sql` rather than redirecting stdout.
- EF10 has no analyzer that flags `ToAsyncEnumerable()` used on EF queries; EF11 adds one. Use **`AsAsyncEnumerable()`** to stream EF queries. `ToAsyncEnumerable` comes from the .NET 10 BCL `System.Linq.AsyncEnumerable`.

### 3.3 Experimental APIs and diagnostics

- **EF9102** is the only EF9xxx ID documented anywhere in these checkouts. It comes from the Cosmos `ToPageAsync()` call, which is "annotated as experimental". Suppress it narrowly at the call site:

```csharp
#pragma warning disable EF9102
var page = await context.Sessions.OrderBy(s => s.Id).ToPageAsync(pageSize: 10, continuationToken: null);
#pragma warning restore EF9102
```

- NativeAOT and query precompilation are "highly experimental". They need the C# interceptors opt-in (`:33-37`), and publishing reports trimming/AOT warnings (`:74`). The docs give no EF diagnostic ID.
- Cosmos vector search is **no longer experimental** in EF10.
- `EF1001` (internal API usage) appears only in EF6-era docs (`ef-docs/entity-framework/core/what-is-new/ef-core-6.0/whatsnew.md:2927`).
- Do **not** invent other EF9xxx IDs (none found by grep over all of `upstream/`). If the compiler reports one, confirm it and suppress only at the call site.

### 3.4 Provider-specific limitations (EF10)

- **SQL Server / Azure SQL:**
  - `vector` and `json` types need SQL Server 2025 or Azure SQL, plus `UseAzureSql` or `UseCompatibilityLevel(170)` for `json`.
  - The provider supports SQL Server 2019 onwards.
  - The SQL Server `json` type does not support `DISTINCT` over JSON arrays.
  - Full-text catalogs and indexes must be created with raw migration SQL.
- **SQLite:**
  - JSON is stored in text columns.
  - Microsoft.Data.Sqlite 10.x uses `SQLitePCLRaw.bundle_e_sqlite3` (2.x) and still supports .NET Framework. Do **not** apply the EF11/SQLitePCLRaw 3.x package changes.
  - `APPLY`-based translations (SelectMany with correlated collection selectors) may not translate on SQLite.
- **Cosmos:** see 3.2. Cosmos complex types and indexing-policy APIs are EF11 only.
- **Npgsql / PostgreSQL:** not covered by these docs.

---

## 4. GUARDS: EF Core 11 / .NET 11 only. Must NOT appear in EF Core 10 (net10.0) code

| EF11 / .NET 11 API or behavior | What it is | EF10 alternative |
| --- | --- | --- |
| **`FullJoin(...)`** (Queryable/Enumerable/AsyncEnumerable) | Full outer join, translated to `FULL JOIN`. The method **does not exist on net10.0**, not even for in-memory LINQ. | Use LeftJoin plus Concat of unmatched right-side rows (code A), or raw SQL with `context.Database.SqlQuery<TDto>($"... FULL JOIN ...")` |
| `LeftJoin`/`RightJoin`/`Join`/`GroupJoin` **without a result selector** (tuple results), or with an `IEqualityComparer` | .NET 11 overloads | Always pass a result selector: `(o, i) => new { o, i }` |
| **`MaxByAsync` / `MinByAsync` / `MaxBy` / `MinBy` translation** | Returns the element with the maximum/minimum key, translated to `TOP(1) ... ORDER BY ... DESC` | `OrderByDescending(key).ThenBy(b => b.Id).FirstOrDefaultAsync()` (code B). On EF10, `Queryable.MaxBy` (BCL since .NET 6) is not translated and fails at runtime. Verified on EF Core 10.0.x: `context.Blogs.MaxByAsync(...)` does not compile (CS1061); `AsAsyncEnumerable().MaxByAsync(...)` compiles but runs on the client over the whole table with unloaded navigations. |
| `HasVectorIndex(b => b.Embedding, "cosine")`, `.VectorSearch(...)`, `.WithApproximate()`, `VectorSearchResult<T>` | Approximate (ANN) search with `VECTOR_SEARCH()`; experimental in SQL Server | Exact search: `OrderBy(b => EF.Functions.VectorDistance("cosine", b.Embedding, v)).Take(k)`. Any vector index must be created with raw SQL. |
| Vectors not loaded by default | EF11 leaves `SqlVector` properties null on entities | In EF10 they are loaded. Use explicit projections to avoid that. |
| `HasFullTextCatalog`, `HasFullTextIndex`, `.UseKeyIndex`, `.UseCatalog`, `.HasChangeTracking(FullTextChangeTracking.Manual)`, `.UseLanguage`, `.IsDefault()`, `.IsAccentSensitive()` | Full-text DDL created by migrations | `migrationBuilder.Sql("CREATE FULLTEXT ...", suppressTransaction: true)` |
| `FreeTextTable(...)`, `ContainsTable(...)`, `FullTextSearchResult<T>` | Ranked full-text table-valued functions | `EF.Functions.FreeText/Contains` (no rank), or `FromSql`/`SqlQuery` with `FREETEXTTABLE` |
| SQL Server hybrid search (FTS TVF + `VectorSearch` + `FullJoin`) | RRF over SQL Server results | Raw SQL, or two queries merged on the client |
| `EF.Functions.JsonContains(...)`, automatic `JSON_CONTAINS` for primitive-collection `Contains` | SQL Server 2025 `JSON_CONTAINS` | `b.Tags.Contains("x")` still works on EF10 but translates to `OPENJSON` |
| `EF.Functions.JsonPathExists(...)` | `JSON_PATH_EXISTS` | Raw SQL (`FromSql`) |
| JSON indexes, `HasIndex("Contact.Address.City")`, `HasIndex("Items[].Sku")` | `CREATE JSON INDEX` / indexes on complex paths | Raw SQL in a migration |
| `HasKey(c => c.CustomerId.Value)`, `HasIndex(c => c.Address.PostalCode)`, `HasIndex("Address.PostalCode")` | Keys/indexes on complex-type properties | Not supported. Promote the value to a scalar property of the entity, or create the index with raw migration SQL. |
| `modelBuilder.Entity<T>().Property(e => e.Details.Description)` (chained member access) | Configures complex-type properties through chaining | `.ComplexProperty(e => e.Details).Property(d => d.Description).HasMaxLength(500)` |
| Complex types / JSON columns on **TPT/TPC** entities | — | TPH, or redesign the hierarchy |
| **Cosmos complex types** (`ComplexProperty` / `ComplexCollection` on the Cosmos provider) | Embedded value objects | Owned types (`OwnsOne`/`OwnsMany`), which Cosmos embeds by default |
| Cosmos `HasAutomaticIndexing().Except(...)`, composite and complex `HasIndex` emitted to the indexing policy | Indexing policy from the model | Configure the container indexing policy outside EF. EF10 emits only vector and full-text indexes. |
| Cosmos transactional batches by default, `BulkExecutionEnabled()`, `SessionTokenManagementMode(...)`, `Database.GetSessionToken()` / `UseSessionToken()` | Atomic batches, bulk mode, session tokens | Use `CosmosClient` directly (`context.Database.GetCosmosClient()`) |
| Cosmos model discriminator named `"Discriminator"`, `HasEmbeddedDiscriminatorName(...)`, `AppContext` switch `Microsoft.EntityFrameworkCore.EscapeIllegalCosmosIdCharacters` | EF11 renames and switches | In EF10, use `EF.Property<string>(e, "$type")`. EF10 escapes ids by default and needs no switch. (`HasEmbeddedDiscriminatorName` is documented only in the EF11 breaking changes; verify before using.) |
| `ExcludeForeignKeyFromMigrations()` | Keeps the FK in the model without creating a DB constraint | No documented EF10 API |
| `HasPeriodStart(e => e.PeriodStart)` / `HasPeriodEnd(e => e.PeriodEnd)` lambda overloads (temporal period columns as CLR properties) | — | Shadow period properties: `EF.Property<DateTime>(e, "PeriodStart")` |
| Translation of `DateTimeOffset.DateTime`, `.UtcDateTime`, `.LocalDateTime`, `.Offset.TotalMinutes`, `.ToOffset()`, `new DateTimeOffset(dt[, off])`, and `EF.Functions.DateTrunc(...)` | New SQL Server translations | Not translated in EF10. Materialize first and convert on the client. For truncation to the day, `dateTime.Date` translates (`CONVERT(date, ...)`). |
| Ordered `string.Join` / `string.Concat` aggregates (`g.OrderBy(...).Select(...)` producing `STRING_AGG ... WITHIN GROUP` / `group_concat ... ORDER BY`) | Ordered aggregation in SQL | The unordered `string.Join(sep, g.Select(x => x.P))` translates. Order on the client after materializing. |
| GroupBy improvements: navigation access over a per-group top result, aggregates over reference navigations | Better GroupBy translation | Such queries may fail on EF10. Split the query or project keys first. |
| SQLite `UInt128` parameter binding | — | Store as text or decimal yourself |
| `dotnet ef database update X --add`; `migrations remove --offline/--connection`; `database drop --connection`; `.config/dotnet-ef.json`; PMC `-NoBuild` on `Add-Migration`/`Update-Database`; `--context "*"` | Tooling | Run `migrations add` then `database update`; pass `--project`, `--startup-project` and `--framework` on every call; run once per context |
| Migration classes named `_20261118152232_AddBlog`; latest migration ID stored in the snapshot | — | EF10 names the class `AddBlog`, and the snapshot has no ID |
| `DbQueryConcurrencyException`, `CoreEventId.OwnedEntityMappedToJsonCollectionWarning`, `RelationalEventId.MigrationsNotFound` (as the EF11 throw-by-default) | New EF11 diagnostics and exceptions | Don't reference them. See 3.2 for EF10 behavior. |
| `EFScaffoldModelStage`/`EFPrecompileQueriesStage` as the **only** switches; `EFOptimizeContext` removed | EF11 MSBuild change | EF10 still honors `EFOptimizeContext` |
| Microsoft.Data.SqlClient 7.0 by default; `Microsoft.Data.SqlClient.Extensions.Azure`; SQLitePCLRaw 3.x provider and bundle changes; Microsoft.Data.Sqlite targeting `net10.0` only | Package graph of EF11 | EF10 uses SqlClient 6.x. Opting into SqlClient 7.1.x is allowed. EF10 uses SQLitePCLRaw `bundle_e_sqlite3` 2.x. |

**Code A: full outer join on EF10 (no `FullJoin`)**. This is a pattern, not from the docs. Check the generated SQL. Keep the projected types identical on both sides of `Concat`, and use `Concat` (UNION ALL), not `Union`.

```csharp
var left = context.Customers.LeftJoin(context.Orders,
    c => c.Id, o => o.CustomerId,
    (c, o) => new { CustomerId = (int?)c.Id, CustomerName = c.Name, OrderId = (int?)o.Id });

var rightOnly = context.Orders
    .Where(o => !context.Customers.Any(c => c.Id == o.CustomerId))
    .Select(o => new { CustomerId = (int?)null, CustomerName = (string?)null, OrderId = (int?)o.Id });

var full = await left.Concat(rightOnly).ToListAsync();
// Or: context.Database.SqlQuery<CustomerOrderRow>($"SELECT ... FROM Customers c FULL JOIN Orders o ON c.Id = o.CustomerId")
```

**Code B: top-by on EF10 (no `MaxBy` / `MaxByAsync` translation)**

```csharp
// EF11: await context.Blogs.MaxByAsync(b => b.Posts.Count());
var blogWithMostPosts = await context.Blogs
    .OrderByDescending(b => b.Posts.Count())
    .ThenBy(b => b.Id)              // deterministic tie-break
    .FirstOrDefaultAsync();         // MinBy: OrderBy(...).ThenBy(...).FirstOrDefaultAsync()
```
