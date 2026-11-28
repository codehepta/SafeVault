using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.TestHost;
using Net10Examples.Web;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseTestServer();
builder.Logging.ClearProviders();
builder.Services.AddOrderValidation();
builder.Services.AddSingleton<IOrderRules, FakeRules>();
builder.Services.AddStarterOpenApi();

var app = builder.Build();
app.MapStarterOpenApi();
app.MapCreateOrder();
app.MapPriceStream();
await app.StartAsync();
var client = app.GetTestClient();

var failures = 0;
async Task Check(string name, Func<Task<string?>> body)
{
    string? problem;
    try { problem = await body(); } catch (Exception ex) { problem = $"{ex.GetType().Name}: {ex.Message}"; }
    Console.WriteLine($"{(problem is null ? "ok  " : "FAIL")} {name}{(problem is null ? "" : " -> " + problem)}");
    if (problem is not null) failures++;
}

await Check("MapOpenApi(\"/openapi/{documentName}.yaml\") serves YAML, OpenAPI 3.1", async () =>
{
    var res = await client.GetAsync("/openapi/v1.yaml");
    var text = await res.Content.ReadAsStringAsync();
    return res.IsSuccessStatusCode && text.StartsWith("openapi: '3.1") && text.Contains("title: Starter API") && text.Contains("Bearer")
        ? null : $"{(int)res.StatusCode} {text[..Math.Min(80, text.Length)]}";
});

await Check("JSON document is OpenAPI 3.1 with the bearer requirement on operations", async () =>
{
    var text = await client.GetStringAsync("/openapi/v1.json");
    return text.Contains("\"openapi\": \"3.1") && text.Contains("\"security\"") && text.Contains("\"bearerFormat\": \"JWT\"")
        ? null : text[..Math.Min(120, text.Length)];
});

await Check("AddValidation(): DataAnnotations on the record reject bad input with 400 problem details", async () =>
{
    var res = await client.PostAsJsonAsync("/orders", new { number = "x", total = 0, customerId = 1 });
    var text = await res.Content.ReadAsStringAsync();
    return res.StatusCode == HttpStatusCode.BadRequest && res.Content.Headers.ContentType?.MediaType == "application/problem+json"
           && text.Contains("Number") && text.Contains("Total")
        ? null : $"{(int)res.StatusCode} {text}";
});

await Check("Endpoint filter runs async DB rules after attribute validation (same 400 shape)", async () =>
{
    var res = await client.PostAsJsonAsync("/orders", new { number = "A-100", total = 5, customerId = 99 });
    var text = await res.Content.ReadAsStringAsync();
    return res.StatusCode == HttpStatusCode.BadRequest && text.Contains("CustomerId") ? null : $"{(int)res.StatusCode} {text}";
});

await Check("Valid order -> 201", async () =>
{
    var res = await client.PostAsJsonAsync("/orders", new { number = "A-101", total = 5, customerId = 1 });
    return res.StatusCode == HttpStatusCode.Created ? null : $"{(int)res.StatusCode}";
});

await Check("TypedResults.ServerSentEvents streams text/event-stream with event: price", async () =>
{
    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    using var res = await client.GetAsync("/prices", HttpCompletionOption.ResponseHeadersRead, cts.Token);
    using var reader = new StreamReader(await res.Content.ReadAsStreamAsync(cts.Token));
    var first = await reader.ReadLineAsync(cts.Token);
    var second = await reader.ReadLineAsync(cts.Token);
    return res.Content.Headers.ContentType?.MediaType == "text/event-stream" && first == "event: price" && second!.StartsWith("data: {")
        ? null : $"{res.Content.Headers.ContentType} | {first} | {second}";
});

await app.StopAsync();
Console.WriteLine(failures == 0 ? "all checks passed" : $"{failures} check(s) failed");
return failures == 0 ? 0 : 1;

sealed class FakeRules : IOrderRules
{
    public Task<bool> CustomerExistsAsync(int customerId, CancellationToken ct) => Task.FromResult(customerId == 1);
    public Task<bool> NumberTakenAsync(string number, CancellationToken ct) => Task.FromResult(number == "A-1");
}
