// expect: CS0246
// .NET 11 added Zstandard compression. On net10.0 use Brotli (BrotliStream) or GZip.
using System.IO.Compression;
namespace Guards;
public static class ZstdGuard
{
    public static Stream Wrap(Stream s) => new ZstandardStream(s, CompressionMode.Compress);
}
