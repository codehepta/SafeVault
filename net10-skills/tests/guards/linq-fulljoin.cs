// expect: CS1061
// .NET 11 / EF Core 11 added FullJoin. On net10.0 use LeftJoin + Concat (see efcore-10).
namespace Guards;
public static class FullJoinGuard
{
    public static object Run(IQueryable<int> left, IQueryable<int> right) =>
        left.FullJoin(right, l => l, r => r, (l, r) => new { l, r });
}
