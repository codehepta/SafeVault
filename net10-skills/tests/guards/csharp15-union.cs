// expect: CS1001
// C# 15 union types need .NET 11. On net10.0 (C# 14) use a closed record hierarchy (see csharp-14).
namespace Guards;
public record Cat(string Name);
public record Dog(string Name);
public union Pet(Cat, Dog);
