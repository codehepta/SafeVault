using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Net10Examples.BulkUpdates;
using Net10Examples.Data;
using Net10Examples.Queries;

var failures = 0;
var sql = new List<string>();

using var connection = new SqliteConnection("Data Source=:memory:");
connection.Open();

ShopDb NewDb(int tenant = 1) => new(new DbContextOptionsBuilder<ShopDb>()
    .UseSqlite(connection)
    .LogTo(s => { if (s.Contains("Executed DbCommand")) sql.Add(s); }, Microsoft.Extensions.Logging.LogLevel.Information)
    .Options, tenant);

await using (var db = NewDb())
{
    await db.Database.EnsureCreatedAsync();
    var ann = new Customer { Name = "Ann", TenantId = 1, Address = new("Main 1", "Izmir") };
    var bob = new Customer { Name = "Bob", TenantId = 1, Address = new("Side 2", "Ankara") };
    var del = new Customer { Name = "Del", TenantId = 1, IsDeleted = true, Address = new("Old 3", "Izmir") };
    var other = new Customer { Name = "Oth", TenantId = 2, Address = new("Far 4", "Bursa") };
    db.AddRange(ann, bob, del, other);
    db.Orders.AddRange(
        new Order { Number = "A-1", Total = 10, Customer = bob, Lines = [new("sku-1", 2)] },
        new Order { Number = "A-2", Total = 20, Customer = bob },
        new Order { Number = "A-3", Total = 30, Customer = ann });
    await db.SaveChangesAsync();
    db.Shipments.AddRange(
        new Shipment { Number = "S-1", OrderId = 1 },
        new Shipment { Number = "S-2", OrderId = null });
    await db.SaveChangesAsync();
}

async Task Check(string name, Func<ShopDb, Task<string?>> body)
{
    sql.Clear();
    await using var db = NewDb();
    string? problem;
    try { problem = await body(db); }
    catch (Exception ex) { problem = $"{ex.GetType().Name}: {ex.Message.Split('\n')[0]}"; }
    Console.WriteLine($"{(problem is null ? "ok  " : "FAIL")} {name}{(problem is null ? "" : " -> " + problem)}");
    if (problem is not null) failures++;
}

var ct = CancellationToken.None;

await Check("LeftJoin -> one LEFT JOIN statement", async db =>
{
    var rows = await Queries.OrdersWithShipments(db, ct);
    return rows.Count == 3 && sql.Count == 1 && sql[0].Contains("LEFT JOIN") ? null : $"rows={rows.Count} statements={sql.Count}";
});

await Check("Full outer join via LeftJoin + Concat -> one UNION ALL statement", async db =>
{
    var rows = await Queries.FullOuterJoin(db, ct);
    return rows.Count == 4 && sql.Count == 1 && sql[0].Contains("UNION ALL") ? null : $"rows={rows.Count} statements={sql.Count}";
});

await Check("RightJoin -> translated (RIGHT JOIN or equivalent)", async db =>
{
    var rows = await Queries.ShipmentsWithOrders(db, ct);
    return rows.Count == 2 && sql.Count == 1 ? null : $"rows={rows.Count} statements={sql.Count}";
});

await Check("Top customer via OrderByDescending + ThenBy + First", async db =>
{
    var top = await Queries.TopCustomer(db, ct);
    return top?.Name == "Bob" && sql.Count == 1 ? null : $"top={top?.Name}";
});

await Check("GUARD: Queryable.MaxBy is NOT translated by EF Core 10 (throws)", async db =>
{
    try
    {
        _ = db.Customers.MaxBy(c => c.Orders.Count);
        return "MaxBy unexpectedly translated";
    }
    catch (InvalidOperationException) { return null; }
});

await Check("GUARD: 'fixing' MaxByAsync with AsAsyncEnumerable() runs on the CLIENT with unloaded navigations", async db =>
{
    // db.Customers.MaxByAsync(...) does not compile on EF Core 10 (CS1061, see tests/guards).
    // Adding AsAsyncEnumerable() makes it compile against System.Linq.AsyncEnumerable: the whole table is
    // streamed to the client and c.Orders is never loaded, so every count is 0 and the answer is wrong.
    var top = await db.Customers.AsAsyncEnumerable().MaxByAsync(c => c.Orders.Count, cancellationToken: ct);
    var selectedAll = sql.Count == 1 && !sql[0].Contains("ORDER BY") && !sql[0].Contains("LIMIT");
    return selectedAll && top?.Name != "Bob" ? null : $"top={top?.Name} sql={sql.FirstOrDefault()}";
});

await Check("Named filters: IgnoreQueryFilters([\"SoftDelete\"]) keeps the tenant filter", async db =>
{
    var all = await Queries.IncludingDeleted(db, ct);
    var names = string.Join(",", all.Select(c => c.Name).Order());
    return names == "Ann,Bob,Del" ? null : names;
});

await Check("Complex type mapped to JSON can be filtered", async db =>
{
    var names = await Queries.CustomersIn(db, "Izmir", ct);
    return names.SequenceEqual(["Ann"]) ? null : string.Join(",", names);
});

await Check("ExecuteUpdateAsync with a statement lambda (conditional setters)", async db =>
{
    var n = await BulkUpdates.Reprice(db, 2m, resetViews: true, ct);
    var total = await db.Orders.SumAsync(o => o.Total, ct);
    return n == 3 && total == 120m ? null : $"updated={n} total={total}";
});

await Check("ExecuteDeleteAsync through a named-filter bypass", async db =>
{
    var n = await BulkUpdates.PurgeDeleted(db, ct);
    return n == 1 ? null : $"deleted={n}";
});

Console.WriteLine(failures == 0 ? "all checks passed" : $"{failures} check(s) failed");
return failures == 0 ? 0 : 1;
