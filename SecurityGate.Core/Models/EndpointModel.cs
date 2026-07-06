namespace SecurityGate.Core.Models;

public sealed record EndpointModel(
    string Path,
    string Method,
    bool RequiresAuthentication,
    IReadOnlyCollection<string> SecuritySchemes)
{
    public string DisplayName => $"{Method.ToUpperInvariant()} {Path}";
}
