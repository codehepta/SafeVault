// ASP.NET Core 10 Server-Sent Events: TypedResults.ServerSentEvents over an IAsyncEnumerable.
using System.Net.ServerSentEvents;
using System.Runtime.CompilerServices;

namespace Net10Examples.Web;

public sealed record PriceTick(string Symbol, decimal Price);

public static class SseEndpoints
{
    public static void MapPriceStream(this IEndpointRouteBuilder app)
    {
        // Typed payloads are JSON-serialized; eventType sets the SSE "event:" field.
        app.MapGet("/prices", (CancellationToken ct) => TypedResults.ServerSentEvents(Ticks(ct), eventType: "price"));

        // Full control over each event (id, retry) with SseItem<T>.
        app.MapGet("/prices/raw", (CancellationToken ct) => TypedResults.ServerSentEvents(Items(ct)));
    }

    private static async IAsyncEnumerable<PriceTick> Ticks([EnumeratorCancellation] CancellationToken ct)
    {
        for (var i = 0; !ct.IsCancellationRequested; i++)
        {
            yield return new PriceTick("NET", 100 + i);
            await Task.Delay(TimeSpan.FromSeconds(1), ct);
        }
    }

    private static async IAsyncEnumerable<SseItem<PriceTick>> Items([EnumeratorCancellation] CancellationToken ct)
    {
        await foreach (var tick in Ticks(ct))
            yield return new SseItem<PriceTick>(tick, "price") { EventId = tick.Price.ToString() };
    }
}
