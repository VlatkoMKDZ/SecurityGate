using Microsoft.Extensions.Logging;
using SecurityGate.Core.Abstractions;
using SecurityGate.Core.Models;

namespace SecurityGate.Modules.Authentication;

public sealed class AuthenticationValidationModule : ISecurityModule
{
    private readonly HttpClient _httpClient;
    private readonly ILogger<AuthenticationValidationModule> _logger;

    public AuthenticationValidationModule(HttpClient httpClient, ILogger<AuthenticationValidationModule> logger)
    {
        _httpClient = httpClient;
        _logger = logger;
    }

    public async Task<IEnumerable<Finding>> ExecuteAsync(SecurityContext context, CancellationToken cancellationToken)
    {
        var findings = new List<Finding>();
        foreach (var endpoint in context.Endpoints.Where(e => e.RequiresAuthentication && !context.Options.IsExcluded(e)))
        {
            using var request = HttpRequestBuilder.Create(context, endpoint);
            using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            _logger.LogInformation("Anonymous request to {Endpoint} returned {StatusCode}", endpoint.DisplayName, (int)response.StatusCode);
            if ((int)response.StatusCode is 200 or 201 or 202)
            {
                findings.Add(new Finding
                {
                    Id = "AUTHN-001",
                    Title = "Anonymous Access Allowed",
                    Severity = Severity.High,
                    Endpoint = endpoint.DisplayName,
                    Description = "An endpoint declared as protected by OpenAPI security requirements accepted an anonymous request.",
                    Evidence = $"Anonymous request returned HTTP {(int)response.StatusCode}; content length: {response.Content.Headers.ContentLength?.ToString() ?? "unknown"}.",
                    Recommendation = "Require authentication middleware and authorization policies for this endpoint, then update the OpenAPI contract to match runtime behavior."
                });
            }
        }
        return findings;
    }
}
