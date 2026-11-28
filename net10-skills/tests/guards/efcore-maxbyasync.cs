// expect: CS1061
// EF Core 11 translates MaxByAsync/MinByAsync. On EF Core 10 use OrderByDescending(...).ThenBy(...).FirstOrDefaultAsync().
// Do not "fix" the error with AsAsyncEnumerable(): that evaluates on the client over the whole table.
using Microsoft.EntityFrameworkCore;
namespace Guards;
public sealed class Blog { public int Id { get; set; } public int Rank { get; set; } }
public sealed class BlogDb(DbContextOptions<BlogDb> o) : DbContext(o) { public DbSet<Blog> Blogs => Set<Blog>(); }
public static class MaxByAsyncGuard
{
    public static Task<Blog?> Top(BlogDb db) => db.Blogs.MaxByAsync(b => b.Rank);
}
