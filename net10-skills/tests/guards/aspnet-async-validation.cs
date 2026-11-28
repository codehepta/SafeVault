// expect: CS0246
// ASP.NET Core 11 added AsyncValidationAttribute. On net10.0 run async checks in the handler or an endpoint filter.
using System.ComponentModel.DataAnnotations;
namespace Guards;
public sealed class UniqueAttribute : AsyncValidationAttribute
{
}
