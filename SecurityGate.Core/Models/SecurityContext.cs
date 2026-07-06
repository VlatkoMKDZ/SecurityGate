namespace SecurityGate.Core.Models;

public sealed class SecurityContext
{
    public required Uri Target { get; init; }
    public required Uri Swagger { get; init; }
    public required IReadOnlyCollection<EndpointModel> Endpoints { get; init; }
    public required IReadOnlyDictionary<string, string> Tokens { get; init; }
    public required ScanOptions Options { get; init; }
}

public sealed class ScanOptions
{
    public IReadOnlyCollection<string> ExcludedEndpoints { get; init; } = Array.Empty<string>();
    public IReadOnlyDictionary<string, Severity> HeaderSeverity { get; init; } = new Dictionary<string, Severity>(StringComparer.OrdinalIgnoreCase);
    public IReadOnlyDictionary<string, IReadOnlyCollection<string>> RoleAccessRules { get; init; } = new Dictionary<string, IReadOnlyCollection<string>>(StringComparer.OrdinalIgnoreCase);
    public bool IsExcluded(EndpointModel endpoint) => ExcludedEndpoints.Any(pattern => endpoint.DisplayName.Contains(pattern, StringComparison.OrdinalIgnoreCase) || endpoint.Path.Contains(pattern, StringComparison.OrdinalIgnoreCase));
}
