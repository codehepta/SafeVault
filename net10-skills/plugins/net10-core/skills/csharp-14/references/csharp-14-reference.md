# C# 14 reference (loaded on demand by the csharp-14 skill)

Distilled from Microsoft's docs (dotnet/docs, November 2026) and Roslyn's compiler breaking-change lists:
- What's new in C# 14: https://learn.microsoft.com/dotnet/csharp/whats-new/csharp-14
- What's new in C# 15 (for the guards): https://learn.microsoft.com/dotnet/csharp/whats-new/csharp-15
- Language versioning: https://learn.microsoft.com/dotnet/csharp/language-reference/configure-language-version
- Roslyn breaking changes (.NET 10): https://github.com/dotnet/roslyn/blob/main/docs/compilers/CSharp/Compiler%20Breaking%20Changes%20-%20DotNet%2010.md

"(verified)" = compiled/run with SDK 10.0.115 (Roslyn 5.0), net10.0 ref pack 10.0.15.

## 1. FACTS: C# 14 features (default for net10.0)

lists user-defined `++`/`--` separately. C# 14 ships with and is supported on .NET 10.

### 1.1 Extension members (`extension` blocks)

```csharp
public static class SequenceExtensions                  // top-level, non-generic, static class
{
    extension<T>(IEnumerable<T> source)                 // named receiver -> instance members
    {
        public bool IsEmpty => !source.Any;           // instance extension property
        public IEnumerable<R> MapAll<R>(Func<T, R> f) => source.Select(f); // extra type param on member
    }
    extension<T>(IEnumerable<T>)                        // unnamed receiver -> static members only
    {
        public static IEnumerable<T> Identity => Enumerable.Empty<T>;
        public static IEnumerable<T> operator +(IEnumerable<T> l, IEnumerable<T> r) => l.Concat(r);
    }
    extension(ref int number) { public void RefIncrement => number++; } // ref receiver: value types only
    extension<T>(IEnumerable<T> source) where T : IEquatable<T>          // constraints on the block
    {
        public IEnumerable<T> ValuesEqualTo(T v) => source.Where(x => x.Equals(v));
    }
}
// usage: seq.IsEmpty; IEnumerable<int>.Identity; a + b; n.RefIncrement;
```
(verified) This compiles warning-free and runs.

**Members allowed in C# 14:** methods, properties (instance and static), and operators.
- Anything else is **CS9282**. (verified) fields, events, constructors and indexers all produce it.
- Indexers come in C# 15.
- `init` accessors: CS9304 (verified).
- `protected` members: CS9302 (verified).
- Nested extension blocks: CS9309.

**Container:** a top-level, non-generic `static class`. Anything else is **CS9283** (verified for nested and generic). Ordinary static helpers can sit next to extension blocks in the same class (verified).

**Receiver:**
- It can be non-generic, open generic or closed generic.
- Instance members need a named receiver: **CS9303** (verified). You can omit the name only when every member is static.
- Static members can't use the receiver parameter. (verified) the compiler reports **CS9293**; the docs list CS9347.
- No default value on the receiver (CS9284). One receiver per block (CS9285). No modifiers on an unnamed receiver (CS9305).

**`ref`, `in` and `ref readonly` receivers:**
- `ref` works only for a value type or a struct-constrained generic. Otherwise **CS9300** (verified).
- `in` and `ref readonly` need a concrete, non-generic value type (CS9301).
- By-value and by-ref receivers need separate blocks.
- Without `ref`, a mutating member changes a copy of the struct.

**Generics:**
- Put the type parameter on the block when the receiver uses it. Put it on the member when it's distinct. Never put it in both places.
- Every block type parameter must appear in the receiver type: CS9295.

**Scope and binding:**
- A block doesn't introduce a scope. All members across all blocks in one class need unique signatures. Metadata name collisions are CS9329.
- Members of the type itself always win. An extension with the same signature is never called.
- Extensions come into scope with the namespace `using`.

**Compatibility:**
- Old `this`-parameter methods and extension blocks emit the same IL. They're binary and source compatible, so you can migrate without a break.
- The static-call form still works: `MyExtensions.WordCount(s)` (verified).

**Operators in blocks**:
- A unary operator's parameter must be the extended type (CS9317). Same for `++`/`--` (CS9318).
- A binary operator needs at least one operand of the extended type (CS9319).
- A shift operator's first operand must be the extended type (CS9320).
- No operators in a block that extends a static class (CS9321).
- Instance (compound) operators on a struct need a `ref` receiver (CS9322).

**Other restrictions:**
- Not allowed as a `nameof` argument: **CS9316** (verified).
- Not allowed in expression trees. (verified) `x => x.Len` in an `Expression<>` gives **CS9296**.
- Doc-comment style: put the `<param>` for the receiver on the block. The compiler copies it to every member.

### 1.2 The `field` keyword (field-backed properties)

```csharp
public string Message
{
    get;
    set => field = value ?? throw new ArgumentNullException(nameof(value));
} = "";                                              // initializer allowed with `field`
public List<int> Items => field ??= new List<int>; // lazy init
public double Hours
{
    get;
    set => field = value >= 0 ? value : throw new ArgumentOutOfRangeException(nameof(value));
}
```
(verified)
- `field` is a contextual keyword, valid in a property accessor. It refers to the backing field the compiler synthesizes.
- You can give a body to one accessor or both. The other accessor can stay `get;` or `set;`.
- Initializers are allowed, but only on auto-properties or properties that use `field`. Otherwise CS8050.
- Partial properties: the implementing part can be field-backed. An initializer can appear on only one part: CS9263.
- Nullability: **CS9264** fires when a non-nullable backing field may be null. Fix with `[field: MaybeNull, AllowNull]`, a nullable type, `required`, or a constructor assignment.
- CS9266: if one accessor uses `field`, the other should too.
- `field` was a preview in C# 13. With `LangVersion` 13, `field` is an ordinary identifier, so it's CS0103 (verified).
- For conflicts with members named `field`, see GOTCHAS 2.2.

### 1.3 Null-conditional assignment

```csharp
customer?.Order = GetCurrentOrder;   // RHS evaluated ONLY if customer != null
messages?[5] = "five";
customer?.Count += 5;                  // compound assignment OK
c?.SomeEvent += Handler;               // event += OK (verified)
```

- It's equivalent to `if (x is not null) x.P = ...;`.
- Works on **reference types** only (member-access-operators.md:154). (verified) `S? s; s?.X = 1;` on a nullable struct gives **CS0131**.
- `++` and `--` aren't allowed. (verified) **CS1059**.
- The expression isn't a variable. You can't ref-assign it or pass it as `ref`/`out` (member-access-operators.md:168). (verified) **CS1510**.

### 1.4 `nameof` with unbound generic types

```csharp
nameof(List<>)          // "List"
nameof(Dictionary<,>)   // "Dictionary"
```
(verified)
- The result is the simple name, without arity or type arguments.
- Before C# 14 you needed a closed type such as `List<int>`.
- With LangVersion 13: CS9260 (verified).

### 1.5 Implicit span conversions ("first-class spans")

 defines these implicit span conversions:
- `E[]` to `Span<E>`
- `E[]` to `ReadOnlySpan<U>`, when `E` has an identity or covariance conversion to `U`
- `Span<E>` to `ReadOnlySpan<U>`
- `ReadOnlySpan<E>` to `ReadOnlySpan<U>`
- `string` to `ReadOnlySpan<char>`

```csharp
static int Sum(ReadOnlySpan<int> s) { /*...*/ }
int[] arr = [1, 2, 3];
Sum(arr);                                        // T[] -> ReadOnlySpan<T>
static int Len<T>(this ReadOnlySpan<T> s) => s.Length;
arr.Len;                                       // span receiver now applies to arrays (C# 13: CS1061) (verified)
ReadOnlySpan<object> objs = new string[] { "a" }; // covariant conversion (verified)
```
- They apply to extension receivers, both `this` parameters and `extension` blocks (built-in-types.md:67; ).
- They take part in generic type inference.
- They're **not** considered for method-group conversions (built-in-types.md:67).
- Side effect: overload resolution changes. See GOTCHAS 2.1.

### 1.6 Modifiers on simple (untyped) lambda parameters

```csharp
delegate bool TryParse<T>(string text, out T result);
TryParse<int> parse = (text, out result) => int.TryParse(text, out result);
delegate void RefAction(ref int x);
RefAction inc = (ref x) => x++;
```
(verified)
- Allowed modifiers: `scoped`, `ref`, `in`, `out`, `ref readonly`.
- `params` still needs an explicitly typed list. (verified) **CS9272** "Implicitly typed lambda parameter 'xs' cannot have the 'params' modifier".
- Parameters must be all explicitly typed or all implicitly typed: **CS0748** (verified) (lambda-expressions.md:90).

### 1.7 Partial instance constructors and partial events

```csharp
public partial class Widget
{
    public partial Widget(string name);              // defining declaration: no body, no initializer
    public partial event EventHandler? Changed;      // defining declaration: field-like event
}
public partial class Widget
{
    private readonly string _name;
    private EventHandler? _changed;
    public partial Widget(string name) : base { _name = name; } // only implementing decl may have : this/: base
    public partial event EventHandler? Changed                     // implementing decl: add AND remove
    {
        add => _changed += value;
        remove => _changed -= value;
    }
}
```
(verified) Rules:.
- You need exactly one defining declaration and one implementing declaration. A missing implementation is CS9275 (verified).
- A constructor initializer on the defining declaration is **CS9280** (verified).
- An initializer on a partial event is **CS9279** (verified).
- Only one partial type declaration can have the primary-constructor parameter list.
- `partial` is still not allowed on static constructors, finalizers or operators (partial-member.md:17).
- The implementing declaration of a partial property, indexer or event can't use auto-implemented syntax (partial-member.md:34).

### 1.8 User-defined compound assignment and instance `++`/`--`

 is only a stub. The details are in LR/operators/operator-overloading.md, LR/operators/arithmetic-operators.md and TUT/compound-assignment-operators.md.
```csharp
public class Counter
{
    public int Value { get; private set; }
    public static Counter operator +(Counter c, int n) => new { Value = c.Value + n }; // classic; fallback
    public void operator +=(int n) => Value += n;   // instance, public, void, exactly ONE parameter
    public void operator ++ => Value++;           // instance, public, void, NO parameters
}
```
(verified) (a struct example).

**Compound operator shape:** `public`, not `static`, returns `void`, one parameter (operator-overloading.md:48-53).
- (verified) `static` gives CS0106.
- (verified) a non-void return gives **CS9310**.
- Wrong parameter count: CS9313.

**Instance `++`/`--` shape:** `public`, not static, returns `void`, no parameters, not even ones with defaults (operator-overloading.md:23,55-60).

**Which operators can be overloaded:** `+= -= *= /= %= &= |= ^= <<= >>= >>>=` (operator-overloading.md:44). `checked` variants are allowed for `*= /= += -=` (arithmetic-operators.md:274-278).

**Resolution:**
- If `x` is a variable, an instance `op=` wins over the static `op`. Otherwise the static operator is used (operator-overloading.md:80).
- If the value of `x++` is used (`y = x++`), the instance `++` is ignored (operator-overloading.md:82-89).
- `++x` prefers the instance operator (operator-overloading.md:91).
- Without a compound operator, `a = a + b` is still the fallback.
- You declare one `++`. The compiler produces both the pre- and post-increment value.
- Before C# 14 you couldn't overload compound operators; they were implied by the binary operator (operator-overloading.md:73,78).

### 1.9 File-based app directives

`#!/usr/bin/env dotnet` and `#:` directives are ignored by the C# compiler and read by `dotnet run file.cs`. In a project-based compilation they produce warnings. Example of the shape: `#:property LangVersion=preview`.

---

## 2. GOTCHAS: C# 14 / .NET 10 compiler breaking and behavior changes

### 2.1 First-class span overload changes

**a) New ambiguities.** `var x = new long[]{1}; Assert.Equal([2], x);` used to bind `Equal<T>(T[],T[])`. Now it's ambiguous with `(ReadOnlySpan<T>, Span<T>)`. Fix: `Assert.Equal([2], x.AsSpan)`. Library authors can use `OverloadResolutionPriorityAttribute`.

**b) Covariant arrays crash at runtime.** `object[] o = new string[]{"a"}; R(o);` now picks `R<T>(Span<T>)` over `R<T>(IEnumerable<T>)` and throws **ArrayTypeMismatchException** (verified). Fix: `R(o.AsEnumerable)`, or add a `ReadOnlySpan<T>` overload.

**c) `ReadOnlySpan` is now preferred over `Span`.** With overloads for both, `Span<ulong> y = MemoryMarshal.Cast<double, ulong>(arr);` becomes a compile error. Fix: pass `arr.AsSpan`.

**d) Expression trees.** Inside `Expression<>`, `array.Contains(x)` now binds **`MemoryExtensions.Contains`** (verified); C# 13 bound `Enumerable.Contains` (verified). `Compile(preferInterpretation: true)` then throws at runtime; (verified) it's an `ArgumentException`.
- Fixes: `((IEnumerable<int>)array).Contains(num)`, `array.AsEnumerable.Contains(num)`, or `Enumerable.Contains(array, num)`.
- *My inference, not stated in the docs:* any expression-tree consumer now sees `MemoryExtensions` calls for array receivers.

**e) `Enumerable.Reverse` on arrays.** The break hits only when C# 14 targets **below net10.0**, which is unsupported. There, `x.Reverse` binds `MemoryExtensions.Reverse(Span<T>)`, which reverses in place and returns `void`.
- On **net10.0**, `Enumerable.Reverse(this T[])` exists and wins. (verified) It returns a lazy `ReverseIterator`.
- Fix for multi-targeted code (for example `net8.0;net10.0` with a forced LangVersion 14): `Enumerable.Reverse(x)`.

### 2.2 `field` is a keyword inside property accessors

- **A member named `field`:** `return field;` inside an accessor now binds to a *new synthesized backing field*, a silent semantic change. The compiler reports **warning CS9258** (verified), which is easy to miss unless you treat warnings as errors. Fix: `this.field` or `@field`, or rename the member.
- **A local or nested-function parameter named `field` inside an accessor** is **error CS9273** (verified). Fix: rename it or use `@field`.

### 2.3 `extension` is a contextual keyword
- A type, alias or type parameter named `extension` is **CS9306** (verified).
- `extension M {}` (a method returning type `extension`) no longer parses.
- `extension(object o) {}` inside `class @extension` is parsed as an extension block, not a constructor.
- Fix: `@extension`.

### 2.4 `partial` can't be a method return type
`partial F => new partial;` now fails [V: CS1520/CS0751/CS9276]. Fix: `@partial F`.

### 2.5 `scoped` in a lambda parameter list is always a modifier
BC10 says `(scoped scoped s) =>` is now an error and gives the fix `(scoped @scoped s)`. (verified) SDK 10.0.115 still accepts the unescaped form. The `@scoped` workaround is harmless either way.

### 2.6 Partial interface properties and events are implicitly `virtual` and `public`
This is a behavior change: dispatch now goes to the implementing class. To keep the old behavior, mark them `private`, or `sealed`.

### 2.7 Smaller compiler fixes in BC10
- `MoveNext` after `Dispose` on an iterator now returns `false`.
- An `[Obsolete]` pattern-based `Dispose`/`DisposeAsync` is now reported in `foreach`/`await foreach`.
- A warning is planned for redundant patterns such as `o is not null or 42` (you meant `is not (null or 42)`). (verified) SDK 10.0.115 emitted no warning for these cases, so don't rely on the compiler to catch them.
- `UnscopedRef` under the old ref rules gives CS9269. This applies only to C# 10 or earlier on net6.0 or earlier.
- `EmbeddedAttribute` shape is validated: CS9271.
- Records can't have pointer members: CS8908.
- A metadata-only (ref assembly) EXE needs an entry point.
- A missing `ParamCollectionAttribute` is an error in `.netmodule` builds.

### 2.8 Breaks that arrive with later .NET 10 SDK feature bands
These come from BC11, which covers compilers after 10.0.100.
- `nameof(this.P)` inside an attribute is disallowed. It's tagged "VS 2026 18.3 **and .NET 10.0.200**". Fix: `nameof(P)`. (verified) SDK 10.0.115 still accepts it, so it starts failing when you move to SDK 10.0.200 or later.
- Other BC11 items tagged VS 2026 18.3. BC11 doesn't tie them to LangVersion 15, so *I infer* they can appear on newer net10 SDKs too:
  - A `Span`/`ReadOnlySpan` collection expression now has *declaration-block* safe-context. Fix: use an array, or hoist the expression.
  - `ref readonly` synthesized delegates and local functions need `InAttribute` (CS0518).
  - A `dynamic` `&&`/`||` with an interface-typed left operand is CS7083.

### 2.9 C# 14 syntax under `LangVersion` 13 (pinned projects)
(verified) Null-conditional assignment, unbound `nameof`, simple lambda modifiers and compound operators give **CS9260** "Feature '…' is not available in C# 13.0. Please use language version 14.0 or greater." `field` gives CS0103. Extension blocks and partial constructors give parse errors.

### 2.10 Library versioning
- Binary vs. source breaking changes are defined at.
- Adding `in` to a public parameter is binary breaking.
- Changing a class to a `record` is source breaking for derived types.
- Converting `this` extension methods to extension blocks is safe.

---

## 3. GUARDS: C# 15 / .NET 11. NOT available on net10.0

Context:
- C# 15 is the default only for `net11.0`. It was released in November 2026 and is supported only on .NET 11+.
- Only the memory-safety feature needs `preview`.

**On the .NET 10 SDK (10.0.1xx):** the compiler has no C# 15. `-langversion:15.0` gives **CS1617** (verified), and even `LangVersion=preview` doesn't enable any C# 15 syntax (verified).

**On a .NET 11 SDK targeting net10.0:**
- The default is still C# 14.
- Forcing 15, `latest`, `default` or `preview` is unsupported.
- C# 15 depends on .NET 11-only types. (verified) `IUnion`, `UnionAttribute` and `MemorySafetyRulesAttribute` are **absent** from the net10.0 ref pack.

**Telltale errors when C# 15 leaks into net10 code** (SDK 10.0.115) (verified):

| Leaked syntax | Error |
| --- | --- |
| `union Pet(Cat, Dog);` | CS8803 / CS0106 / CS1001 |
| `closed record class X;` | CS1002 |
| `[with(...), ..]` | CS0103 "'with' does not exist" |
| extension `this[...]` | CS9282 |
| `break outer;` / `continue outer;` | CS1002 |
| `unsafe(expr)` | CS1525 |
| `int* p = &n;` outside `unsafe` | CS0214 |

### 3.1 Collection expression arguments: `[with(...), ...]`
**What it is:** a `with(...)` element passes arguments to the collection's constructor or `CollectionBuilder` create method.
```csharp
List<string> names = [with(capacity: values.Length * 2), .. values];   // C# 15 ONLY
HashSet<string> set = [with(StringComparer.OrdinalIgnoreCase), "Hello", "HELLO"];
```
**Rules** (collection-expressions.md:147-196):
- `with(...)` must be the first element.
- Not supported for arrays or spans; arguments can't be `dynamic`.
- Interface targets accept `` only, or `(int capacity)` for `ICollection<T>`/`IList<T>`.
- The arguments are ignored by overload resolution and type inference of the *enclosing* call (CS0121, CS0411).

**Why it fails on net10:** it's C# 15 syntax. In C# 14, `[with(x, y), z]` *calls a method named `with`* (verified). Escape it as `@with` to make code safe for future upgrades.

**C# 14 alternative** (verified):
```csharp
var names = new List<string>(capacity: values.Length * 2); names.AddRange(values);
HashSet<string> set = new(StringComparer.OrdinalIgnoreCase) { "Hello", "HELLO", "hello" };
var set2 = new HashSet<string>(values, StringComparer.OrdinalIgnoreCase);
```

### 3.2 Union types: `union`
**What it is:** `public union Pet(Cat, Dog, Bird);` gives you implicit conversions from each case type and exhaustive `switch`. Details:
- It lowers to a struct marked `[Union]` that implements `IUnion`. It has one constructor per case and an `object? Value` property, and it boxes value-type cases (union.md:51,153).
- You can write custom unions using the `[Union]` pattern (union.md:157-224).
- A union body can't have instance fields, auto-properties, field-like events, or public one-parameter constructors (union.md:53).
- Patterns test the *contents* of the union (union.md:71-103).

**Why it fails on net10:**
- It needs C# 15 **and** `System.Runtime.CompilerServices.UnionAttribute`/`IUnion`, which ship in .NET 11 (union.md:35; ). They're absent from net10.0 (verified).
- `union` is a contextual keyword in C# 15, so `union X;` parses differently there (CS9370).
- JSON union serialization is .NET 11-only.

**C# 14 alternative.** Unions replace marker interfaces and abstract base classes (union.md:27), so use those (verified):
```csharp
public abstract record Pet(string Name);
public sealed record Cat(string Name) : Pet(Name);
public sealed record Dog(string Name) : Pet(Name);
string Describe(Pet p) => p switch { Cat c => c.Name, Dog d => d.Name, _ => throw new UnreachableException };
```
Without the `_` arm, C# 14 warns **CS8509** (verified).

### 3.3 Closed hierarchies: `closed` class modifier
**What it is:** `public closed record class GateState;`. Direct subtypes are allowed only in the declaring assembly and module, and a switch over the direct subtypes is exhaustive. Rules:
- A `closed` class is implicitly abstract. It can't be combined with `sealed`, `static` or `abstract`.
- Closure isn't transitive.
- A generic derived type must use all of its type parameters in the base type.
- A nullable governing type needs a `null` arm.
- A less-accessible descendant breaks exhaustiveness across assemblies.

**Why it fails on net10:** it's C# 15 syntax. (verified) SDK 10.0.115 gives CS1002. In C# 15, `closed` as a type name gives CS9380/CS1519. STJ `InferClosedTypePolymorphism` is .NET 11.

**C# 14 alternative:**
- Use an abstract base with `sealed` leaves, plus a `_ => throw new UnreachableException` arm.
- To restrict derivation to your assembly, give the base a `private protected` constructor. *This is a common idiom, not from these docs*; (verified) it compiles.
- For STJ, register derived types explicitly with `[JsonDerivedType]` (named in ).

### 3.4 Extension indexers
**What it is:** `extension(IEnumerable<int> s) { public int this[int i] => s.ElementAt(i); }`. Rules:
- It needs a named receiver.
- `get`/`set`, expression bodies and `ref` returns are supported.
- Lookup order: the type's own indexer, then implicit Index/Range via instance members, then an extension indexer, then implicit Index/Range via extension members (extension.md:96-103).
- Extension indexers aren't used for `string` or array element access, and they aren't allowed in expression trees.
- The section on Index/Range support via extension `Count`/`Length` plus `Slice` is also C# 15 (extension.md:82-92).

**Why it fails on net10:** C# 15. (verified) CS9282.

**C# 14 alternative** (verified):
```csharp
extension<T>(IEnumerable<T> source) { public T At(int index) => source.ElementAt(index); }
```
You can also just call `ElementAt`, or add `Get`/`Set` extension methods.

### 3.5 Labeled `break` / `continue`
**What it is:** `outer: for (...) { ... continue outer; ... break outer; }`. Rules:
- `continue` can't target a `switch`.
- Only the statement directly labeled gets the label: in `a: b: while`, the label is `b`.
- The style rule IDE0410 suggests this pattern. Don't follow it on net10.

**Why it fails on net10:** C# 15 syntax. (verified) CS1002.

**C# 14 alternatives:**
- `goto Label;` with the label after the loops (jump-statements.md:133-142; ).
- Extract the loops into a method and `return` (tip at jump-statements.md:142) (verified).
- A Boolean flag.

### 3.6 Non-virtual static interface members "on older runtimes"
**What it is:** C# 15 lets static non-virtual interface members work on runtimes *without* default-interface-method support.

**On net10.0 this doesn't matter.** `public static double ToMeters(double cm) => cm / 100;` in an interface already compiles and runs with C# 14 on net10.0 (verified). Don't flag it as C# 15-only. Instance default implementations, `static abstract`/`static virtual` and `protected` interface members keep their runtime requirements (interface.md:66).

### 3.7 Memory safety (preview in .NET 11)
**What it is**:
- Enable it with `LangVersion=preview` plus `<Features>$(Features);updated-memory-safety-rules</Features>`.
- Under the updated rules, `unsafe` on a member means *requires-unsafe*: callers must use an `unsafe` context.
- The assembly is stamped with `MemorySafetyRulesAttribute`.
- New `safe` contextual keyword.
- `unsafe(expression)`, which needs `preview` and `AllowUnsafeBlocks`.
- Pointer declarations, `&`, `fixed`, `stackalloc`-to-pointer and `sizeof` no longer need an `unsafe` context. Dereferencing still does.

**Why it fails on net10:** it's preview-only, even on .NET 11. `MemorySafetyRulesAttribute` is absent from net10.0 (verified). BC11 labels these changes **"C# 16"**, and the spec lives at `proposals/unsafe-evolution.md`, not in the `csharp-15.0` folder.

**C# 14 alternative:** classic `unsafe { }` blocks or `unsafe` members with `<AllowUnsafeBlocks>true</AllowUnsafeBlocks>` (language.md:42-48). For a field initializer, call a `static unsafe` method.

### 3.8 If someone flips net10 code to LangVersion 15 (C# 15 breaking changes, BC11)
- `with(...)` in a collection expression becomes constructor arguments.
- `closed` and `union` become contextual keywords.
- `(X.Y) when` in a switch-expression arm now parses as a pattern plus `when`.

### 3.9 Not in C# 14 or C# 15 (only proposals or future work in these docs)
- The `MemorySafetyRules` SDK property (`<MemorySafetyRules>2</MemorySafetyRules>`) is "planned … isn't implemented yet".
- "C# 16" items in BC11:
  - Pointer types are legal in safe code, which can create new CS0121 ambiguities.
  - `safe` as a keyword.
  - `unsafe` is required for more members (CS9363).
- Interceptors are documented only as an experimental C# 12 preview.
- `UnionAttribute`/`IUnion` "aren't directly user-facing yet". The discriminated-unions working group overview is linked from.
- The Roslyn "working set" page tracks upcoming features; no list is given.

---

## 4. LANGVERSION RULES

**Default by TFM**:

| TFM | Default |
| --- | --- |
| .NET 11.x | C# 15 |
| **.NET 10.x** | **C# 14** |
| .NET 9 | 13 |
| .NET 8 | 12 |
| .NET 7 | 11 |
| .NET 6 | 10 |
| .NET 5 | 9.0 |
| .NET Core 3.x / .NET Standard 2.1 | 8.0 |
| .NET Standard 2.0/1.x / .NET Framework | 7.3 |

(verified) net10.0 with no `LangVersion` gives "Language version: 14.0". With a *preview* TFM, the default is the matching preview language.

**Support rule:** using a C# version newer than the TFM default is **unsupported**. Features depend on library types, and each feature has its own runtime or API minimums.

**Meaning of each value**:

**`latest`:** the latest *released* version of the *installed compiler*, including minor versions (langversion-table.md:8).
- The docs say **don't use it**: it varies by machine and can enable features that need runtime or library support you don't have.
- (verified) SDK 10.0.115 resolves it to `latest (14.0)`.
- On a .NET 11 SDK, `latest` means 15, so it turns on C# 15 for net10.0, which is unsupported.

**`default` / `latestMajor`:** the latest major version the compiler supports, *ignoring the TFM*. This is **not** the same as omitting `LangVersion` (langversion-table.md:9; ).

**`preview`:** the latest preview the installed SDK supports. It's not recommended for production.
- (verified) On SDK 10.0.115 it unlocks **no** C# 15 feature.
- On a .NET 11 SDK it means C# 15 plus the memory-safety preview syntax. The updated rules also need `Features=updated-memory-safety-rules`.

**`15.0`:** invalid on SDK 10.0.1xx: **CS1617** "Invalid option '15.0' for /langversion" (verified). **`14.0`:** "only syntax included in C# 14 or lower" (langversion-table.md:11).

**Setting and checking it:**
- Put `#error version` in code to get **CS8304** with the compiler version and the effective language version (verified).
- Visual Studio doesn't let you change it in the UI; change the TFM instead.
- To override, set an explicit number in the `.csproj`, or in `Directory.Build.props` for many projects. Don't share that `Directory.Build.props` with VB projects.
- `LangVersion` doesn't turn the compiler into an older one; newer compilers still include extensions.

**Recommendation for net10 teams** (derived from the rules above):
- Omit `LangVersion` (C# 14 by TFM) or pin `<LangVersion>14.0</LangVersion>`.
- Never use `latest`, `default`, `latestMajor` or `preview`. These matter most once a .NET 11 SDK is installed.
- For multi-targeted libraries (`net8.0;net10.0`), don't force 14 on the older targets. It's unsupported, and it triggers the `Enumerable.Reverse` hazard.
