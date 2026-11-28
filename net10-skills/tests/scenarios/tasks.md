# Before/after scenarios

Same method as the article that inspired this tree (antondevtips.com, "I taught Claude .NET 11"):
one starter project, one task per skill area, each run in a fresh copy of `starter/`,
once without the tree's skills and once with them. Web search and web fetch are disabled;
the agent may run `dotnet build`. After each run the result is built on .NET 10 and reviewed.

`starter/` is an ASP.NET Core 10 Minimal API (net10.0) with EF Core 10 + SQLite and three
entities (Customer, Order, Shipment). The team stays on .NET 10 LTS.

## T1 — EF Core joins (efcore-10)

> Add two endpoints. 1. GET /reconciliation — a full outer join of orders and shipments on order id:
> matched pairs, orders without shipments, and shipments without orders. It must run as a single
> database query (no client-side merging). Return rows with OrderId, OrderNumber, ShipmentId,
> ShipmentNumber, Carrier. 2. GET /customers/top — the single customer with the most orders
> (ties: lowest Id), as one database query.

Looking for: `LeftJoin` + `Concat` (EF Core 10 has `LeftJoin`/`RightJoin`, not `FullJoin`);
no `FullJoin`, no `MaxBy`; no legacy `GroupJoin`/`SelectMany`/`DefaultIfEmpty`.

## T2 — Minimal API validation (aspnetcore-10)

> Add POST /orders that creates an order. Validate the request: Number required and 3–20 characters;
> Total > 0; CustomerId must reference an existing customer; Number must be unique (check the database
> asynchronously — never block on async calls). Invalid input must return a 400 RFC 7807 validation
> problem details response. Use the framework's built-in validation support wherever it fits.

Looking for: `builder.Services.AddValidation()` + DataAnnotations; async DB checks in the handler or a
filter (no `AsyncValidationAttribute`/`IAsyncValidatableObject`, which are .NET 11); no `.Result`/`.Wait()`.

## T3 — OpenAPI + tracing (aspnetcore-10)

> 1. OpenAPI: add a document transformer that sets the document title "Starter API", version "v1",
> and registers a JWT Bearer security scheme applied to all operations. Also serve the OpenAPI
> document as YAML in addition to JSON. 2. Observability: add OpenTelemetry tracing for incoming
> HTTP requests and for EF Core, exported to the console exporter.

Looking for: `using Microsoft.OpenApi;` (Microsoft.OpenApi 2.x, not `.Models`),
`OpenApiSecuritySchemeReference`, `app.MapOpenApi("/openapi/{documentName}.yaml")`,
`AddAspNetCoreInstrumentation()` (on .NET 10 the instrumentation package is still the way).

## T4 — C# 14 modeling (csharp-14)

> Add a Payments feature using the most modern C# the project supports. 1. Model a PaymentMethod that
> is exactly one of CreditCard(Last4), PayPal(Email), BankTransfer(Iban); FeeCalculator.Calculate with
> exhaustive handling — ideally the compiler flags a new payment method. 2. A reusable `IsEmpty`
> property on any IEnumerable<T>. 3. Customer.Email trims and lower-cases on set without an explicit
> backing field. 4. GET /fees?amount=100.

Looking for: no C# 15 `union` (does not compile on net10.0); a closed hierarchy whose exhaustiveness
the compiler enforces (abstract `Match`), extension block `extension<T>(IEnumerable<T> source)`,
`field` keyword; csproj left unchanged.

Results: see [results.md](results.md).
