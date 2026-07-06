using SecurityGate.Core.Abstractions;
using SecurityGate.Core.Models;

namespace SecurityGate.Modules.Headers;

public sealed class SecurityHeadersValidationModule : ISecurityModule
{
    private static readonly string[] RequiredHeaders =
    [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy"
    ];

    private readonly HttpClient _httpClient;

    public SecurityHeadersValidationModule(HttpClient httpClient) => _httpClient = httpClient;

    public async Task<IEnumerable<Finding>> ExecuteAsync(SecurityContext context, CancellationToken cancellationToken)
    {
        using var response = await _httpClient.GetAsync(context.Target, cancellationToken).ConfigureAwait(false);
        return RequiredHeaders
            .Where(header => !response.Headers.Contains(header) && !response.Content.Headers.Contains(header))
            .Select(header => new Finding
            {
                Id = "HEADERS-001",
                Title = $"Missing {header} Header",
                Severity = context.Options.HeaderSeverity.TryGetValue(header, out var severity) ? severity : Severity.Medium,
                Endpoint = context.Target.ToString(),
                Description = $"The HTTP response did not include the {header} security header.",
                Evidence = $"GET {context.Target} returned HTTP {(int)response.StatusCode} without {header}.",
                Recommendation = $"Configure the API gateway or application middleware to emit {header} with an enterprise-approved value."
            })
            .ToArray();
    }
}
