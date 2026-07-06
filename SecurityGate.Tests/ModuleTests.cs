using Microsoft.Extensions.Logging.Abstractions;
using SecurityGate.Core.Models;
using SecurityGate.Modules.Authentication;
using SecurityGate.Modules.Authorization;
using SecurityGate.Modules.Headers;
using SecurityGate.Reporting;
using SecurityGate.Configuration.Models;

namespace SecurityGate.Tests;

public sealed class ModuleTests
{
    [Fact]
    public async Task AuthenticationModule_FindsAnonymousAccessOnProtectedEndpoint()
    {
        var context = Context(new[] { new EndpointModel("/api/users", "GET", true, new[] { "bearer" }) });
        using var client = new HttpClient(new StubHandler("{}", 200)) { BaseAddress = new Uri("https://example.test") };
        var module = new AuthenticationValidationModule(client, NullLogger<AuthenticationValidationModule>.Instance);

        var findings = (await module.ExecuteAsync(context, CancellationToken.None)).ToArray();

        Assert.Single(findings);
        Assert.Equal("AUTHN-001", findings[0].Id);
        Assert.Equal(Severity.High, findings[0].Severity);
    }

    [Fact]
    public async Task AuthorizationModule_FindsLowerPrivilegeSuccessWhenRuleDisallowsRole()
    {
        var options = new ScanOptions { RoleAccessRules = new Dictionary<string, IReadOnlyCollection<string>>(StringComparer.OrdinalIgnoreCase) { ["/api/admin"] = new[] { "admin" } } };
        var context = Context(new[] { new EndpointModel("/api/admin/users", "GET", true, new[] { "bearer" }) }, options, new Dictionary<string, string> { ["admin"] = "a", ["user"] = "u" });
        using var client = new HttpClient(new StubHandler("{\"secret\":true}", 200));
        var module = new AuthorizationValidationModule(client, NullLogger<AuthorizationValidationModule>.Instance);

        var findings = (await module.ExecuteAsync(context, CancellationToken.None)).ToArray();

        Assert.Single(findings);
        Assert.Equal(Severity.Critical, findings[0].Severity);
        Assert.Contains("user", findings[0].Evidence);
    }

    [Fact]
    public async Task SecurityHeadersModule_MapsMissingHeaderSeverity()
    {
        var options = new ScanOptions { HeaderSeverity = new Dictionary<string, Severity>(StringComparer.OrdinalIgnoreCase) { ["Content-Security-Policy"] = Severity.High } };
        using var client = new HttpClient(new StubHandler("ok", 200));
        var findings = (await new SecurityHeadersValidationModule(client).ExecuteAsync(Context(Array.Empty<EndpointModel>(), options), CancellationToken.None)).ToArray();

        Assert.Contains(findings, f => f.Title == "Missing Content-Security-Policy Header" && f.Severity == Severity.High);
    }

    [Fact]
    public void PipelineGate_HonorsThresholds()
    {
        var result = new ScanResult { Target = new Uri("https://example.test"), EndpointsDiscovered = 1, Findings = new[] { new Finding { Severity = Severity.High } } };
        Assert.True(PipelineGate.ShouldFail(result, new RuleConfiguration { FailOnHigh = true }));
        Assert.False(PipelineGate.ShouldFail(result, new RuleConfiguration { FailOnHigh = false, FailOnCritical = true }));
    }

    private static SecurityContext Context(IReadOnlyCollection<EndpointModel> endpoints, ScanOptions? options = null, IReadOnlyDictionary<string, string>? tokens = null) => new()
    {
        Target = new Uri("https://example.test"),
        Swagger = new Uri("https://example.test/swagger.json"),
        Endpoints = endpoints,
        Tokens = tokens ?? new Dictionary<string, string> { ["admin"] = "a", ["user"] = "u" },
        Options = options ?? new ScanOptions()
    };
}
