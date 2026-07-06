namespace SecurityGate.Configuration.Validation;

public sealed record ConfigurationValidationResult(bool IsValid, IReadOnlyCollection<string> Errors)
{
    public static ConfigurationValidationResult Success { get; } = new(true, Array.Empty<string>());
    public static ConfigurationValidationResult Failure(IEnumerable<string> errors) => new(false, errors.ToArray());
}
