using Microsoft.Extensions.Logging;
using Microsoft.OpenApi.Models;
using Microsoft.OpenApi.Readers;
using SecurityGate.Core.Abstractions;
using SecurityGate.Core.Models;

namespace SecurityGate.Core.Discovery;

public sealed class OpenApiDiscoveryEngine : IOpenApiDiscoveryEngine
{
    private static readonly IReadOnlyDictionary<OperationType, string> Methods = new Dictionary<OperationType, string>
    {
        [OperationType.Get] = "GET",
        [OperationType.Post] = "POST",
        [OperationType.Put] = "PUT",
        [OperationType.Delete] = "DELETE",
        [OperationType.Patch] = "PATCH",
        [OperationType.Head] = "HEAD",
        [OperationType.Options] = "OPTIONS"
    };

    private readonly HttpClient _httpClient;
    private readonly ILogger<OpenApiDiscoveryEngine> _logger;

    public OpenApiDiscoveryEngine(HttpClient httpClient, ILogger<OpenApiDiscoveryEngine> logger)
    {
        _httpClient = httpClient;
        _logger = logger;
    }

    public async Task<IReadOnlyCollection<EndpointModel>> DiscoverAsync(Uri swaggerUri, CancellationToken cancellationToken)
    {
        await using var stream = await _httpClient.GetStreamAsync(swaggerUri, cancellationToken).ConfigureAwait(false);
        var document = new OpenApiStreamReader().Read(stream, out var diagnostic);
        if (diagnostic.Errors.Count > 0)
        {
            _logger.LogWarning("OpenAPI document parsed with {ErrorCount} diagnostics: {Errors}", diagnostic.Errors.Count, string.Join("; ", diagnostic.Errors.Select(e => e.Message)));
        }

        var endpoints = new List<EndpointModel>();
        foreach (var (path, pathItem) in document.Paths)
        {
            foreach (var (operationType, operation) in pathItem.Operations)
            {
                if (!Methods.TryGetValue(operationType, out var method))
                {
                    continue;
                }

                var schemes = ResolveSecuritySchemes(document, operation).ToArray();
                var requiresAuthentication = OperationRequiresAuthentication(document, operation);
                endpoints.Add(new EndpointModel(path, method, requiresAuthentication, schemes));
            }
        }

        _logger.LogInformation("Discovered {EndpointCount} endpoints from {SwaggerUri}", endpoints.Count, swaggerUri);
        return endpoints;
    }

    private static bool OperationRequiresAuthentication(OpenApiDocument document, OpenApiOperation operation)
    {
        if (operation.Security is not null)
        {
            return operation.Security.Any(requirement => requirement.Count > 0);
        }

        return document.SecurityRequirements.Any(requirement => requirement.Count > 0);
    }

    private static IEnumerable<string> ResolveSecuritySchemes(OpenApiDocument document, OpenApiOperation operation)
    {
        var requirements = operation.Security ?? document.SecurityRequirements;
        foreach (var requirement in requirements)
        {
            foreach (var scheme in requirement.Keys)
            {
                yield return scheme.Reference?.Id ?? scheme.Name ?? scheme.Type.ToString();
            }
        }
    }
}
