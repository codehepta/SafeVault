// expect: CS9282
// C# 15 extension indexers. On net10.0 extension blocks allow methods, properties and operators only.
namespace Guards;
public static class ExtensionIndexerGuard
{
    extension<T>(IReadOnlyList<T> list)
    {
        public T this[Index i] => list[i.GetOffset(list.Count)];
    }
}
