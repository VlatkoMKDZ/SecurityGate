using Microsoft.Extensions.Logging.Abstractions;
using SecurityGate.Core.Discovery;

namespace SecurityGate.Tests;

public sealed class OpenApiDiscoveryTests
{
    [Fact]
    public async Task Discovery_EnumeratesPathsMethodsAndSecurity()
    {
        using var client = new HttpClient(new StubHandler("""
{
  "openapi": "3.0.1",
  "info": { "title": "Mock", "version": "1.0" },
  "security": [{ "bearerAuth": [] }],
  "components": { "securitySchemes": { "bearerAuth": { "type": "http", "scheme": "bearer" } } },
  "paths": {
    "/api/users": { "get": { "responses": { "200": { "description": "OK" } } } },
    "/api/public": { "get": { "security": [], "responses": { "200": { "description": "OK" } } } }
  }
}
"""));
        var engine = new OpenApiDiscoveryEngine(client, NullLogger<OpenApiDiscoveryEngine>.Instance);

        var endpoints = await engine.DiscoverAsync(new Uri("https://example.test/swagger.json"), CancellationToken.None);

        Assert.Equal(2, endpoints.Count);
        Assert.Contains(endpoints, e => e.DisplayName == "GET /api/users" && e.RequiresAuthentication && e.SecuritySchemes.Contains("bearerAuth"));
        Assert.Contains(endpoints, e => e.DisplayName == "GET /api/public" && !e.RequiresAuthentication);
    }
}
