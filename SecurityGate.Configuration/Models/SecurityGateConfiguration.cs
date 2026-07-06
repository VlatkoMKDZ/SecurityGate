using SecurityGate.Core.Models;

namespace SecurityGate.Configuration.Models;

public sealed class SecurityGateConfiguration
{
    public string Target { get; set; } = string.Empty;
    public string Swagger { get; set; } = string.Empty;
    public Dictionary<string, string> Tokens { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public RuleConfiguration Rules { get; set; } = new();
    public TestConfiguration Tests { get; set; } = new();
    public List<string> Exclusions { get; set; } = new();
    public Dictionary<string, Severity> HeaderSeverity { get; set; } = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Strict-Transport-Security"] = Severity.Medium,
        ["Content-Security-Policy"] = Severity.High,
        ["X-Frame-Options"] = Severity.Medium,
        ["X-Content-Type-Options"] = Severity.Medium,
        ["Referrer-Policy"] = Severity.Low
    };
    public Dictionary<string, List<string>> RoleAccess { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed class RuleConfiguration
{
    public bool FailOnCritical { get; set; } = true;
    public bool FailOnHigh { get; set; } = true;
    public bool FailOnMedium { get; set; }
}

public sealed class TestConfiguration
{
    public bool Authentication { get; set; } = true;
    public bool Authorization { get; set; } = true;
    public bool Headers { get; set; } = true;
    public bool Disclosure { get; set; } = true;
}
