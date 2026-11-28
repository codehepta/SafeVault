// expect: CS1585
// C# 15 `closed` classes need .NET 11. On net10.0 use an abstract record with a private constructor.
namespace Guards;
public closed abstract record Shape;
