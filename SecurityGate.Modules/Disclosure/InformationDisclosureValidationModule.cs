using System.Text.RegularExpressions;
using SecurityGate.Core.Abstractions;
using SecurityGate.Core.Models;

namespace SecurityGate.Modules.Disclosure;

public sealed class InformationDisclosureValidationModule : ISecurityModule
{
    private static readonly string[] ExposurePaths = ["/swagger", "/swagger/v1/swagger.json", "/openapi.json", "/health", "/version"];
    private static readonly Regex SensitiveBodyPattern = new("(StackTrace|System\\.|Microsoft\\.|NullReferenceException|InvalidOperationException|at .+ in .+:line \\d+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private readonly HttpClient _httpClient;

    public InformationDisclosureValidationModule(HttpClient httpClient) => _httpClient = httpClient;

    public async Task<IEnumerable<Finding>> ExecuteAsync(SecurityContext context, CancellationToken cancellationToken)
    {
        var findings = new List<Finding>();
        await CheckHeadersAsync(context, findings, cancellationToken).ConfigureAwait(false);
        await CheckExposurePathsAsync(context, findings, cancellationToken).ConfigureAwait(false);
        return findings;
    }

    private async Task CheckHeadersAsync(SecurityContext context, List<Finding> findings, CancellationToken cancellationToken)
    {
        using var response = await _httpClient.GetAsync(context.Target, cancellationToken).ConfigureAwait(false);
        foreach (var header in new[] { "Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version" })
        {
            if (response.Headers.TryGetValues(header, out var values) || response.Content.Headers.TryGetValues(header, out values))
            {
                findings.Add(new Finding
                {
                    Id = "DISC-HEADER",
                    Title = $"Technology Disclosure via {header}",
                    Severity = Severity.Low,
                    Endpoint = context.Target.ToString(),
                    Description = "A response header discloses server or framework implementation details.",
                    Evidence = $"{header}: {string.Join(", ", values)}",
                    Recommendation = "Remove technology-identifying headers at the application, reverse proxy, or API gateway layer."
                });
            }
        }
    }

    private async Task CheckExposurePathsAsync(SecurityContext context, List<Finding> findings, CancellationToken cancellationToken)
    {
        foreach (var path in ExposurePaths)
        {
            var uri = HttpRequestBuilder.BuildUri(context.Target, path);
            using var response = await _httpClient.GetAsync(uri, cancellationToken).ConfigureAwait(false);
            var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            if ((int)response.StatusCode is >= 200 and <= 299 && (path.Contains("swagger", StringComparison.OrdinalIgnoreCase) || path.Contains("openapi", StringComparison.OrdinalIgnoreCase)))
            {
                findings.Add(new Finding { Id = "DISC-SWAGGER", Title = "OpenAPI Documentation Exposed", Severity = Severity.Medium, Endpoint = uri.ToString(), Description = "OpenAPI or Swagger documentation is reachable from the target environment.", Evidence = $"HTTP {(int)response.StatusCode} from {uri}.", Recommendation = "Restrict API documentation endpoints in staging gates unless intentionally exposed and protected." });
            }
            else if ((int)response.StatusCode is >= 200 and <= 299 && (path.Contains("health", StringComparison.OrdinalIgnoreCase) || path.Contains("version", StringComparison.OrdinalIgnoreCase)))
            {
                findings.Add(new Finding { Id = "DISC-ENDPOINT", Title = "Operational Endpoint Exposed", Severity = Severity.Low, Endpoint = uri.ToString(), Description = "A health or version endpoint is publicly reachable.", Evidence = $"HTTP {(int)response.StatusCode} from {uri}; length {body.Length}.", Recommendation = "Require authentication, network restrictions, or minimal responses for operational endpoints." });
            }

            if (SensitiveBodyPattern.IsMatch(body))
            {
                findings.Add(new Finding { Id = "DISC-STACK", Title = "Exception Detail Disclosure", Severity = Severity.High, Endpoint = uri.ToString(), Description = "The response body appears to contain exception or stack trace details.", Evidence = body[..Math.Min(300, body.Length)], Recommendation = "Disable developer exception pages and return sanitized error contracts in deployed environments." });
            }
        }
    }
}
