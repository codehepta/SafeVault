// Smaller C# 14 features that compile on net10.0.
namespace Net10Examples.Small;

public delegate bool TryParse<T>(string text, out T result);

public static class SmallFeatures
{
    // nameof with an unbound generic type
    public static string ListName => nameof(List<>); // "List"

    // lambda parameter modifiers without explicit types
    public static TryParse<int> ParseInt = (text, out result) => int.TryParse(text, out result);

    // implicit span conversions: arrays and strings flow into Span/ReadOnlySpan parameters
    public static int Sum(ReadOnlySpan<int> values)
    {
        var total = 0;
        foreach (var v in values) total += v;
        return total;
    }

    public static int UseSpans(int[] numbers) => Sum(numbers);
}

// partial constructors and partial events (declaring + implementing parts)
public partial class Generated
{
    public partial Generated(string name);
    public partial event EventHandler? Changed;
}

public partial class Generated
{
    private readonly string _name;
    public partial Generated(string name) => _name = name;

    private EventHandler? _changed;
    public partial event EventHandler? Changed
    {
        add => _changed += value;
        remove => _changed -= value;
    }

    public override string ToString() => _name;
}

// user-defined compound assignment operator (instance, void-returning)
public sealed class Counter
{
    public int Value { get; private set; }

    public void operator +=(int amount) => Value += amount;
    public void operator ++() => Value++;
}
