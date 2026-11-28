// expect: CS1002
// C# 15 labeled break/continue. On net10.0 extract a method and return, or use goto.
namespace Guards;
public static class LabeledBreakGuard
{
    public static int Find(int[][] grid)
    {
        outer:
        foreach (var row in grid)
            foreach (var cell in row)
                if (cell == 42) break outer;
        return 0;
    }
}
