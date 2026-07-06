using SecurityGate.Core.Models;

namespace SecurityGate.Core.Abstractions;

public interface IOpenApiDiscoveryEngine
{
    Task<IReadOnlyCollection<EndpointModel>> DiscoverAsync(Uri swaggerUri, CancellationToken cancellationToken);
}
