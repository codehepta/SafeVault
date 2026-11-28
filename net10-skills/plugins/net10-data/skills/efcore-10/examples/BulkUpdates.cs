// EF Core 10: ExecuteUpdateAsync takes a regular (statement) lambda, so setters can be conditional.
// Code that builds Expression<Func<SetPropertyCalls<T>, SetPropertyCalls<T>>> no longer compiles.
using Microsoft.EntityFrameworkCore;
using Net10Examples.Data;

namespace Net10Examples.BulkUpdates;

public static class BulkUpdates
{
    public static Task<int> Reprice(ShopDb db, decimal factor, bool resetViews, CancellationToken ct) =>
        db.Orders
            .Where(o => o.Total > 0)
            .ExecuteUpdateAsync(s =>
            {
                s.SetProperty(o => o.Total, o => o.Total * factor);
                if (resetViews)
                {
                    s.SetProperty(o => o.Views, 0);
                }
            }, ct);

    public static Task<int> PurgeDeleted(ShopDb db, CancellationToken ct) =>
        db.Customers.IgnoreQueryFilters(["SoftDelete"]).Where(c => c.IsDeleted).ExecuteDeleteAsync(ct);
}
