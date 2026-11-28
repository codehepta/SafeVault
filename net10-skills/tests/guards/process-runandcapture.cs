// expect: CS0117
// .NET 11 added Process.RunAndCaptureTextAsync. On net10.0 use Process.Start + ReadToEndAsync + WaitForExitAsync.
using System.Diagnostics;
namespace Guards;
public static class ProcessGuard
{
    public static async Task<object> Run() => await Process.RunAndCaptureTextAsync("dotnet", ["--version"]);
}
