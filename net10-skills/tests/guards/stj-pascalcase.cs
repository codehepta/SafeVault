// expect: CS0117
// .NET 11 added JsonNamingPolicy.PascalCase. On net10.0 PascalCase is the default when PropertyNamingPolicy = null.
using System.Text.Json;
namespace Guards;
public static class PascalCaseGuard
{
    public static JsonSerializerOptions Options => new() { PropertyNamingPolicy = JsonNamingPolicy.PascalCase };
}
