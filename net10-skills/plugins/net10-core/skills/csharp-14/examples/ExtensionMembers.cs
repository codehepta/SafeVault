// C# 14 extension blocks: extension properties, static extension members, and classic extension methods
// in one container. The container must be a non-generic, non-nested static class.
namespace Net10Examples.Extensions;

public static class EnumerableExtensions
{
    extension<T>(IEnumerable<T> source)
    {
        // instance extension property: sequence.IsEmpty
        public bool IsEmpty => !source.Any();

        // instance extension method (same as a classic `this` method)
        public IEnumerable<T> WhereNotNull() => source.Where(x => x is not null);
    }

    extension<T>(IEnumerable<T>)
    {
        // static extension member: IEnumerable<int>.Empty — receiver has no parameter name
        public static IEnumerable<T> None => [];
    }
}

public static class StringExtensions
{
    extension(string? value)
    {
        public bool IsBlank => string.IsNullOrWhiteSpace(value);
    }
}

public static class ExtensionUsage
{
    public static bool Demo(List<string> names) =>
        names.IsEmpty || IEnumerable<string>.None.IsEmpty || "  ".IsBlank;
}
