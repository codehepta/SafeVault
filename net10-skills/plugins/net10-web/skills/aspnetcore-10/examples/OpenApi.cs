// ASP.NET Core 10 OpenAPI: Microsoft.AspNetCore.OpenApi 10 + Microsoft.OpenApi 2.x, OpenAPI 3.1 by default.
// Types live in `Microsoft.OpenApi` (NOT `Microsoft.OpenApi.Models`), references are *Reference classes,
// and YAML is built in: map a route that ends in .yaml.
using Microsoft.AspNetCore.OpenApi;
using Microsoft.OpenApi;

namespace Net10Examples.Web;

public sealed class BearerSecurityTransformer : IOpenApiDocumentTransformer
{
    public Task TransformAsync(OpenApiDocument document, OpenApiDocumentTransformerContext context, CancellationToken cancellationToken)
    {
        document.Info = new OpenApiInfo { Title = "Starter API", Version = "v1" };

        // Registers components.securitySchemes.Bearer and the document workspace entry the reference needs.
        document.AddComponent<IOpenApiSecurityScheme>("Bearer", new OpenApiSecurityScheme
        {
            Type = SecuritySchemeType.Http,
            Scheme = "bearer",
            BearerFormat = "JWT",
        });

        var requirement = new OpenApiSecurityRequirement
        {
            [new OpenApiSecuritySchemeReference("Bearer", document)] = [],
        };
        foreach (var operation in document.Paths.Values.Where(p => p.Operations is not null).SelectMany(p => p.Operations!.Values))
        {
            operation.Security ??= [];
            operation.Security.Add(requirement);
        }
        return Task.CompletedTask;
    }
}

public static class OpenApiSetup
{
    public static void AddStarterOpenApi(this IServiceCollection services) =>
        services.AddOpenApi(options => options.AddDocumentTransformer<BearerSecurityTransformer>());

    public static void MapStarterOpenApi(this WebApplication app)
    {
        app.MapOpenApi();                                   // /openapi/v1.json
        app.MapOpenApi("/openapi/{documentName}.yaml");     // /openapi/v1.yaml — no extra package or MapGet
    }
}
