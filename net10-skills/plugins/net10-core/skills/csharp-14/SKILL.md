---
name: csharp-14
description: >
  Use when writing or reviewing C# in a project that targets net10.0 (C# 14 by default), or when
  choosing LangVersion: extension members/extension blocks, extension properties, the `field` keyword,
  null-conditional assignment, partial constructors/events, user-defined compound assignment operators,
  first-class span conversions, and modeling a closed set of cases ("discriminated union", "one of several
  types", exhaustive switch) without C# 15 unions.
  USE FOR: "extension property", "extension block", "static extension", "field keyword", "backing field",
  "?.= assignment", "union type", "closed hierarchy", "OneOf", "exhaustive switch", "CS8509", "CS9258",
  "LangVersion latest", "LangVersion preview", "C# 15".
  DO NOT USE FOR: projects targeting net11.0 or later (C# 15 unions and closed classes are real there),
  F# discriminated unions, or behavior-preserving refactors (use csharp-refactoring).
---

# C# 14 on net10.0

`net10.0` defaults to **C# 14**. C# 15 (unions, `closed`, collection-expression arguments, extension
indexers, labeled `break`/`continue`) needs .NET 11 runtime types and the .NET 11 compiler. Models that saw
C# 15 previews write it into .NET 10 projects; models trained earlier miss C# 14 features entirely.

## Check first

1. `TargetFramework` is `net10.0` and `LangVersion` is **absent** or `14.0`. If you find `latest`, `default`,
   `latestMajor` or `preview`, say so: on a machine with a .NET 11 SDK they switch to C# 15 for a net10.0
   project, which is unsupported and breaks builds that pass elsewhere. Pin the SDK in `global.json`.
2. Do not change `LangVersion`/`TargetFramework` to make a feature compile, and do not add `<WarningsAsErrors>`
   to the project unless asked.

## Facts (C# 14, compiled on SDK 10.0.115)

| Feature | Syntax |
|---|---|
| Extension block | `public static class E { extension<T>(IEnumerable<T> source) { public bool IsEmpty => !source.Any(); } }` — container must be a top-level, non-generic static class |
| Static extension member | `extension<T>(IEnumerable<T>) { public static IEnumerable<T> None => []; }` → `IEnumerable<int>.None` (receiver unnamed) |
| Extension operators | allowed in extension blocks; **indexers, fields, events, constructors are not** (CS9282) |
| `field` keyword | `public string Email { get; set => field = value.Trim(); }` |
| Null-conditional assignment | `customer?.Address?.City = city;` also `+=`; right side evaluated only if receiver non-null. Not `++`/`--` (CS1059), not on nullable structs |
| Unbound `nameof` | `nameof(List<>)` → `"List"` |
| Lambda modifiers without types | `TryParse<int> p = (text, out result) => int.TryParse(text, out result);` (`params` still needs types) |
| Partial constructors / events | `public partial Generated(string name);` + implementing part; same for `partial event` |
| Compound assignment operators | `public void operator +=(int x)` and `public void operator ++()` (instance, `void`, public) |
| Spans | arrays and strings convert implicitly to `Span<T>`/`ReadOnlySpan<T>` |

Compiled examples: [examples/ExtensionMembers.cs](examples/ExtensionMembers.cs), [examples/FieldKeyword.cs](examples/FieldKeyword.cs),
[examples/SmallFeatures.cs](examples/SmallFeatures.cs), [examples/PaymentMethod.cs](examples/PaymentMethod.cs).

## A closed set of cases without unions (the C# 14 answer)

C# 14 cannot prove a class hierarchy is complete, so a `switch` over subclasses always needs a discard arm
(CS8509 otherwise). When the task asks for "exactly one of A, B, C" with compiler help on new cases:

1. `abstract record PaymentMethod` with a **private constructor** and **nested `sealed record`** cases — nobody
   outside can add a case.
2. An abstract `Match<TResult>(Func<A,TResult> a, Func<B,TResult> b, Func<C,TResult> c)` that each case
   overrides. Adding a case adds a parameter, and **every caller stops compiling** until it handles it.
3. Where you use `switch` instead, end with `_ => throw new UnreachableException(...)`.

Do not use a parallel `Kind` enum for exhaustiveness (a new subclass without a new enum member goes unnoticed),
and do not add OneOf-style packages for this. Full code: [examples/PaymentMethod.cs](examples/PaymentMethod.cs).

## Gotchas

- **A member named `field`** inside a property accessor now means the synthesized backing field: silent
  behavior change with only warning **CS9258**. Use `this.field` / `@field` or rename. A local named `field`
  in an accessor is error CS9273.
- **First-class spans change overload resolution:** inside `Expression<>`, `array.Contains(x)` binds to
  `MemoryExtensions.Contains` and interpreted compilation throws; use `Enumerable.Contains(array, x)`.
  Covariant arrays (`object[] o = new string[1]`) passed where a `Span<T>` overload exists throw
  `ArrayTypeMismatchException`; call `.AsEnumerable()`.
- **Multi-targeted libraries** (`net8.0;net10.0`) must not force C# 14 on the older targets: `array.Reverse()`
  then binds the in-place `Span` overload (returns `void`).
- `extension` and `field` are contextual keywords: types/aliases named `extension` → CS9306; escape with `@`.
- **SDK 10.0.200+** rejects `nameof(this.P)` inside attributes (10.0.1xx accepts it). Write `nameof(P)`.

## Guards: C# 15 / .NET 11. Do not write these on net10.0

| C# 15 | Error on SDK 10.0.1xx | C# 14 instead |
|---|---|---|
| `public union Pet(Cat, Dog);`, `[Union]`, `IUnion` | CS1001 / CS8803 (types absent from net10.0) | closed record hierarchy + `Match` (above) |
| `closed` class/record | CS1585 / CS1002 | abstract record + private constructor |
| `[with(capacity: 10), 1, 2]` collection arguments | CS0103 `'with' does not exist` | `new List<int>(10) { 1, 2 }` |
| extension indexers `this[int i]` in an extension block | CS9282 | an extension method `ElementAtOrDefault(...)` |
| `break outer;` / `continue outer;` | CS1002 | extract a method and `return`, or `goto` |
| `LangVersion=15.0` | CS1617 | omit `LangVersion` |
| closed enums | proposal only, not in any C# version | `enum` + `_ => throw` |

Detail (every feature rule, every .NET 10 compiler breaking change, LangVersion semantics):
[references/csharp-14-reference.md](references/csharp-14-reference.md).

## Related skills

- `csharp-refactoring` (Microsoft): safe, behavior-preserving refactors (uses the C# LSP when present).
- `dotnet-breaking-changes` (Microsoft): look up a breaking change by version or diagnostic.
- `migrate-nullable-references` (Microsoft): enabling NRT.
- `csharp-concurrency-patterns` (community): async/await, channels, locking.
