// expect: CS0103
// C# 15 collection expression arguments. On net10.0 (C# 14) use new List<int>(capacity) { ... }.
namespace Guards;
public static class CollectionWithGuard
{
    public static List<int> Make() => [with(capacity: 10), 1, 2];
}
