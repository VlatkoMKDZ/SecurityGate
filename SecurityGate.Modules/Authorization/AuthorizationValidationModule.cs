using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using SecurityGate.Core.Abstractions;
using SecurityGate.Core.Models;

namespace SecurityGate.Modules.Authorization;

public sealed class AuthorizationValidationModule : ISecurityModule
{
    private readonly HttpClient _httpClient;
    private readonly ILogger<AuthorizationValidationModule> _logger;

    public AuthorizationValidationModule(HttpClient httpClient, ILogger<AuthorizationValidationModule> logger)
    {
        _httpClient = httpClient;
        _logger = logger;
    }

    public async Task<IEnumerable<Finding>> ExecuteAsync(SecurityContext context, CancellationToken cancellationToken)
    {
        if (context.Tokens.Count < 2)
        {
            return Array.Empty<Finding>();
        }

        var findings = new List<Finding>();
        foreach (var endpoint in context.Endpoints.Where(e => e.RequiresAuthentication && !context.Options.IsExcluded(e)))
        {
            var observations = new List<RoleObservation>();
            foreach (var (role, token) in context.Tokens)
            {
                using var request = HttpRequestBuilder.Create(context, endpoint, token);
                using var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
                var body = await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
                observations.Add(new RoleObservation(role, (int)response.StatusCode, body.Length, Fingerprint(body)));
            }

            _logger.LogInformation("Authorization observations for {Endpoint}: {Observations}", endpoint.DisplayName, string.Join(", ", observations.Select(o => $"{o.Role}:{o.StatusCode}/{o.BodyLength}")));
            var finding = Evaluate(endpoint, observations, context.Options.RoleAccessRules);
            if (finding is not null)
            {
                findings.Add(finding);
            }
        }
        return findings;
    }

    private static Finding? Evaluate(EndpointModel endpoint, IReadOnlyCollection<RoleObservation> observations, IReadOnlyDictionary<string, IReadOnlyCollection<string>> roleAccessRules)
    {
        var allowedRoles = ResolveAllowedRoles(endpoint, roleAccessRules);
        if (allowedRoles.Count == 0)
        {
            return null;
        }

        var unauthorizedSuccess = observations
            .Where(o => !allowedRoles.Contains(o.Role, StringComparer.OrdinalIgnoreCase) && IsSuccess(o.StatusCode))
            .ToArray();
        if (unauthorizedSuccess.Length == 0)
        {
            return null;
        }

        var allowedSuccess = observations.FirstOrDefault(o => allowedRoles.Contains(o.Role, StringComparer.OrdinalIgnoreCase) && IsSuccess(o.StatusCode));
        var suspicious = unauthorizedSuccess.Select(o => $"{o.Role} -> HTTP {o.StatusCode}, length {o.BodyLength}, fingerprint {o.Fingerprint[..Math.Min(12, o.Fingerprint.Length)]}");
        var comparison = allowedSuccess is null ? "No allowed-role success response was observed." : $"Allowed baseline {allowedSuccess.Role} -> HTTP {allowedSuccess.StatusCode}, length {allowedSuccess.BodyLength}, fingerprint {allowedSuccess.Fingerprint[..12]}.";

        return new Finding
        {
            Id = "AUTHZ-001",
            Title = "Authorization Bypass",
            Severity = Severity.Critical,
            Endpoint = endpoint.DisplayName,
            Description = "A role that is not configured as authorized for this endpoint received a successful response.",
            Evidence = comparison + " Unauthorized success: " + string.Join("; ", suspicious) + ".",
            Recommendation = "Enforce role-based authorization policies on the API and add explicit role access rules to the SecurityGate configuration."
        };
    }

    private static HashSet<string> ResolveAllowedRoles(EndpointModel endpoint, IReadOnlyDictionary<string, IReadOnlyCollection<string>> roleAccessRules)
    {
        foreach (var (pattern, roles) in roleAccessRules)
        {
            if (endpoint.DisplayName.Contains(pattern, StringComparison.OrdinalIgnoreCase) || endpoint.Path.Contains(pattern, StringComparison.OrdinalIgnoreCase))
            {
                return roles.ToHashSet(StringComparer.OrdinalIgnoreCase);
            }
        }
        return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    }

    private static bool IsSuccess(int statusCode) => statusCode is >= 200 and <= 299;
    private static string Fingerprint(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));
    private sealed record RoleObservation(string Role, int StatusCode, int BodyLength, string Fingerprint);
}
