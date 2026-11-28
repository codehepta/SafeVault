// EF Core 10 query patterns. Every query here runs as ONE SQL statement on SQLite.
using Microsoft.EntityFrameworkCore;
using Net10Examples.Data;

namespace Net10Examples.Queries;

// Member-init DTO, not a positional record: Concat/Union cannot be translated after a constructor
// projection ("Unable to translate set operation after client projection has been applied").
public sealed record ReconciliationRow
{
    public int? OrderId { get; init; }
    public string? OrderNumber { get; init; }
    public int? ShipmentId { get; init; }
    public string? ShipmentNumber { get; init; }
}

public static class Queries
{
    // LEFT JOIN with the .NET 10 LeftJoin operator (instead of GroupJoin + SelectMany + DefaultIfEmpty).
    // Always pass a result selector: the selector-less tuple overloads are .NET 11.
    public static Task<List<ReconciliationRow>> OrdersWithShipments(ShopDb db, CancellationToken ct) =>
        db.Orders
            .LeftJoin(db.Shipments,
                o => (int?)o.Id,
                s => s.OrderId,
                (o, s) => new ReconciliationRow
                {
                    OrderId = o.Id, OrderNumber = o.Number,
                    ShipmentId = s == null ? null : s.Id, ShipmentNumber = s == null ? null : s.Number,
                })
            .ToListAsync(ct);

    // FULL OUTER JOIN on EF Core 10: there is no FullJoin before .NET 11 / EF Core 11.
    // LEFT JOIN + the unmatched right side, glued with Concat (UNION ALL) -> still one SQL statement.
    public static Task<List<ReconciliationRow>> FullOuterJoin(ShopDb db, CancellationToken ct)
    {
        var left = db.Orders.LeftJoin(db.Shipments,
            o => (int?)o.Id,
            s => s.OrderId,
            (o, s) => new ReconciliationRow
                {
                    OrderId = o.Id, OrderNumber = o.Number,
                    ShipmentId = s == null ? null : s.Id, ShipmentNumber = s == null ? null : s.Number,
                });

        var rightOnly = db.Shipments
            .Where(s => !db.Orders.Any(o => o.Id == s.OrderId))
            // Both sides of Concat must assign the SAME members, nulls included, or EF cannot translate it.
            .Select(s => new ReconciliationRow
            {
                OrderId = null, OrderNumber = null,
                ShipmentId = s.Id, ShipmentNumber = s.Number,
            });

        return left.Concat(rightOnly).ToListAsync(ct);
    }

    // RIGHT JOIN: keeps every shipment.
    public static Task<List<ReconciliationRow>> ShipmentsWithOrders(ShopDb db, CancellationToken ct) =>
        db.Orders
            .RightJoin(db.Shipments,
                o => (int?)o.Id,
                s => s.OrderId,
                (o, s) => new ReconciliationRow
                {
                    OrderId = o == null ? null : o.Id, OrderNumber = o == null ? null : o.Number,
                    ShipmentId = s.Id, ShipmentNumber = s.Number,
                })
            .ToListAsync(ct);

    // "Top by" on EF Core 10: MaxBy/MaxByAsync are NOT translated before EF Core 11.
    // DO NOT write db.Customers.MaxByAsync(...): it compiles against System.Linq.AsyncEnumerable,
    // streams the whole table to the client, and the navigation it reads is not loaded.
    public static Task<Customer?> TopCustomer(ShopDb db, CancellationToken ct) =>
        db.Customers
            .OrderByDescending(c => c.Orders.Count)
            .ThenBy(c => c.Id)
            .FirstOrDefaultAsync(ct);

    // Named filters: switch off only the soft-delete filter, keep the tenant filter.
    public static Task<List<Customer>> IncludingDeleted(ShopDb db, CancellationToken ct) =>
        db.Customers.IgnoreQueryFilters(["SoftDelete"]).ToListAsync(ct);

    // Complex type properties (JSON) can be queried directly.
    public static Task<List<string>> CustomersIn(ShopDb db, string city, CancellationToken ct) =>
        db.Customers.Where(c => c.Address.City == city).Select(c => c.Name).ToListAsync(ct);
}
