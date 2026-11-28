using Microsoft.EntityFrameworkCore;
using Starter.Data;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlite("Data Source=app.db"));
builder.Services.AddOpenApi();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.MapGet("/customers", async (AppDbContext db, CancellationToken ct) =>
    await db.Customers.AsNoTracking().ToListAsync(ct));

app.Run();
