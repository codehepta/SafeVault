// C# 14 `field`: the compiler-synthesized backing field, usable in either accessor.
namespace Net10Examples.Customers;

public sealed class Customer
{
    public required string Email
    {
        get;
        set => field = value.Trim().ToLowerInvariant();
    }

    // Lazy default without declaring a field.
    public string DisplayName
    {
        get => field ??= Email.Split('@')[0];
        set => field = value;
    }

    public Address? Address { get; set; }
}

public sealed class Address
{
    public string? City { get; set; }
}

public static class NullConditionalAssignment
{
    // C# 14: ?. and ?[] are allowed on the LEFT of = and compound assignment (+=, -=, ...).
    // The right side is evaluated only when the receiver is not null. ++ and -- are not allowed.
    public static void Rename(Customer? customer, string city)
    {
        customer?.Address?.City = city;
    }
}
