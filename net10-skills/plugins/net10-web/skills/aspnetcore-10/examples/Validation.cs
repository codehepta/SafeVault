// ASP.NET Core 10 Minimal API validation: AddValidation() + DataAnnotations, generated at compile time.
// Async rules (database lookups) are NOT attributes on .NET 10 — AsyncValidationAttribute is ASP.NET Core 11.
// Run them in an endpoint filter (reusable) or in the handler, and return the same ValidationProblem shape.
using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Http.HttpResults;

namespace Net10Examples.Web;

public sealed record CreateOrderRequest(
    [Required, StringLength(20, MinimumLength = 3)] string Number,
    [Range(0.01, 1_000_000)] decimal Total,
    [Range(1, int.MaxValue)] int CustomerId);

public interface IOrderRules
{
    Task<bool> CustomerExistsAsync(int customerId, CancellationToken ct);
    Task<bool> NumberTakenAsync(string number, CancellationToken ct);
}

// Runs AFTER the built-in validation filter, so the attributes above have already passed.
public sealed class CreateOrderRulesFilter(IOrderRules rules) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var request = context.GetArgument<CreateOrderRequest>(0);
        var ct = context.HttpContext.RequestAborted;
        var errors = new Dictionary<string, string[]>();

        if (!await rules.CustomerExistsAsync(request.CustomerId, ct))
            errors[nameof(request.CustomerId)] = [$"Customer {request.CustomerId} does not exist."];
        if (await rules.NumberTakenAsync(request.Number, ct))
            errors[nameof(request.Number)] = [$"Order number {request.Number} is already used."];

        return errors.Count > 0 ? TypedResults.ValidationProblem(errors) : await next(context);
    }
}

public static class OrderEndpoints
{
    public static void AddOrderValidation(this IServiceCollection services)
    {
        services.AddProblemDetails();
        services.AddValidation(); // source-generated validation for Minimal API parameters (.NET 10)
    }

    public static RouteHandlerBuilder MapCreateOrder(this IEndpointRouteBuilder app) =>
        app.MapPost("/orders", Results<Created<CreateOrderRequest>, ValidationProblem> (CreateOrderRequest request) =>
                TypedResults.Created($"/orders/{request.Number}", request))
            .AddEndpointFilter<CreateOrderRulesFilter>();
}
