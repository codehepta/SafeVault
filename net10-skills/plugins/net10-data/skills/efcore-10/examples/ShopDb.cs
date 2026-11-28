// Model used by the EF Core 10 examples (SQLite, net10.0, Microsoft.EntityFrameworkCore.Sqlite 10.0.x).
using Microsoft.EntityFrameworkCore;

namespace Net10Examples.Data;

public sealed class Customer
{
    public int Id { get; set; }
    public required string Name { get; set; }
    public bool IsDeleted { get; set; }
    public int TenantId { get; set; }
    public required Address Address { get; set; }          // complex type, stored as JSON
    public List<Order> Orders { get; set; } = [];
}

public sealed class Order
{
    public int Id { get; set; }
    public required string Number { get; set; }
    public decimal Total { get; set; }
    public int Views { get; set; }
    public int CustomerId { get; set; }
    public Customer Customer { get; set; } = null!;
    public List<OrderLine> Lines { get; set; } = [];        // complex collection, stored as JSON
}

public sealed class Shipment
{
    public int Id { get; set; }
    public required string Number { get; set; }
    public int? OrderId { get; set; }
}

// Complex types: no key, value semantics. EF Core 10 maps them to JSON with ToJson().
public sealed record Address(string Street, string City);
public sealed record OrderLine(string Sku, int Quantity);

public sealed class ShopDb(DbContextOptions<ShopDb> options, int tenantId = 1) : DbContext(options)
{
    public DbSet<Customer> Customers => Set<Customer>();
    public DbSet<Order> Orders => Set<Order>();
    public DbSet<Shipment> Shipments => Set<Shipment>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        // Named query filters (EF Core 10): several filters per entity, switch them off one at a time.
        modelBuilder.Entity<Customer>()
            .HasQueryFilter("SoftDelete", c => !c.IsDeleted)
            .HasQueryFilter("Tenant", c => c.TenantId == tenantId);

        // Complex type mapped to a JSON column (replaces OwnsOne(..., b => b.ToJson())).
        modelBuilder.Entity<Customer>().ComplexProperty(c => c.Address, b => b.ToJson());

        // Complex collection: relational providers require JSON mapping.
        modelBuilder.Entity<Order>().ComplexCollection(o => o.Lines, b => b.ToJson());

        modelBuilder.Entity<Order>().HasIndex(o => o.Number).IsUnique();
    }
}
