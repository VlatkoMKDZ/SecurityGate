using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using SecurityGate.Core.Models;
using SecurityGate.Core.Scanning;
using SecurityGate.Modules.Authentication;
using SecurityGate.Modules.Authorization;
using SecurityGate.Modules.Headers;

namespace SecurityGate.Tests;

public sealed class IntegrationScanTests
{
    [Fact]
    public async Task Scanner_RunsModulesAgainstMockApi()
    {
        using var server = new TestServer(new WebHostBuilder().Configure(app =>
        {
            app.Run(async context =>
            {
                if (context.Request.Path == "/api/admin/users")
                {
                    context.Response.StatusCode = 200;
                    await context.Response.WriteAsync("{\"users\":[1]}");
                    return;
                }
                context.Response.StatusCode = 404;
            });
        }));
        using var client = server.CreateClient();
        client.BaseAddress = new Uri("https://mock.test");
        var endpoint = new EndpointModel("/api/admin/users", "GET", true, new[] { "bearer" });
        var context = new SecurityContext
        {
            Target = new Uri("https://mock.test"),
            Swagger = new Uri("https://mock.test/swagger.json"),
            Endpoints = new[] { endpoint },
            Tokens = new Dictionary<string, string> { ["admin"] = "admin-token", ["user"] = "user-token" },
            Options = new ScanOptions { RoleAccessRules = new Dictionary<string, IReadOnlyCollection<string>>(StringComparer.OrdinalIgnoreCase) { ["/api/admin"] = new[] { "admin" } } }
        };
        var modules = new object[]
        {
            new AuthenticationValidationModule(client, NullLogger<AuthenticationValidationModule>.Instance),
            new AuthorizationValidationModule(client, NullLogger<AuthorizationValidationModule>.Instance),
            new SecurityHeadersValidationModule(client)
        }.Cast<SecurityGate.Core.Abstractions.ISecurityModule>();
        var scanner = new SecurityScanner(modules, NullLogger<SecurityScanner>.Instance);

        var result = await scanner.ScanAsync(context, CancellationToken.None);

        Assert.True(result.High > 0);
        Assert.True(result.Critical > 0);
        Assert.True(result.Findings.Count >= 2);
    }
}
