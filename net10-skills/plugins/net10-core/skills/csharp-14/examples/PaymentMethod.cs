// C# 14 has no `union` (that is C# 15 / .NET 11). This is the closed set the compiler can still police:
// private constructor = nobody outside can derive; abstract Match = every case must be handled.
namespace Net10Examples.Payments;

public abstract record PaymentMethod
{
    private PaymentMethod() { }

    public sealed record CreditCard(string Last4) : PaymentMethod
    {
        public override TResult Match<TResult>(Func<CreditCard, TResult> creditCard, Func<PayPal, TResult> payPal,
            Func<BankTransfer, TResult> bankTransfer) => creditCard(this);
    }

    public sealed record PayPal(string Email) : PaymentMethod
    {
        public override TResult Match<TResult>(Func<CreditCard, TResult> creditCard, Func<PayPal, TResult> payPal,
            Func<BankTransfer, TResult> bankTransfer) => payPal(this);
    }

    public sealed record BankTransfer(string Iban) : PaymentMethod
    {
        public override TResult Match<TResult>(Func<CreditCard, TResult> creditCard, Func<PayPal, TResult> payPal,
            Func<BankTransfer, TResult> bankTransfer) => bankTransfer(this);
    }

    // Adding a case = adding a parameter here; every caller then fails to compile (CS7036) until it handles it.
    public abstract TResult Match<TResult>(Func<CreditCard, TResult> creditCard, Func<PayPal, TResult> payPal,
        Func<BankTransfer, TResult> bankTransfer);
}

public static class FeeCalculator
{
    // Compiler-enforced: a new case breaks this call.
    public static decimal Calculate(PaymentMethod method, decimal amount) => method.Match(
        creditCard: _ => amount * 0.029m + 0.30m,
        payPal: _ => amount * 0.034m + 0.35m,
        bankTransfer: _ => 0.25m);

    // Pattern matching also works, but C# 14 cannot prove a class hierarchy is complete:
    // keep the discard arm and make it throw (no CS8509 warning, fails loudly at runtime).
    public static string Describe(PaymentMethod method) => method switch
    {
        PaymentMethod.CreditCard c => $"card ****{c.Last4}",
        PaymentMethod.PayPal p => $"PayPal {p.Email}",
        PaymentMethod.BankTransfer b => $"IBAN {b.Iban}",
        _ => throw new System.Diagnostics.UnreachableException(method.GetType().Name),
    };
}
