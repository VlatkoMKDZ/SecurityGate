using SecurityGate.Configuration;
using SecurityGate.Configuration.Models;
using SecurityGate.Configuration.Validation;
using SecurityGate.Core.Models;

namespace SecurityGate.Tests;

public sealed class ConfigurationTests
{
    [Fact]
    public async Task Loader_ReadsYamlAndValidatesStrongTypes()
    {
        var path = Path.GetTempFileName();
        await File.WriteAllTextAsync(path, """
target: https://staging.company.com
swagger: https://staging.company.com/swagger/v1/swagger.json
tokens:
  admin: admin-token
  manager: manager-token
  user: user-token
rules:
  failOnCritical: true
  failOnHigh: true
tests:
  authentication: true
  authorization: true
  headers: true
  disclosure: true
headerSeverity:
  Content-Security-Policy: High
roleAccess:
  /api/admin:
    - admin
""");

        var config = await new SecurityGateConfigurationLoader().LoadAsync(path, CancellationToken.None);

        Assert.Equal("https://staging.company.com", config.Target);
        Assert.Equal(3, config.Tokens.Count);
        Assert.True(config.Rules.FailOnCritical);
        Assert.Equal(Severity.High, config.HeaderSeverity["Content-Security-Policy"]);
        Assert.Contains("admin", config.RoleAccess["/api/admin"]);
    }

    [Fact]
    public void Validator_RejectsInvalidUris()
    {
        var result = new SecurityGateConfigurationValidator().Validate(new SecurityGateConfiguration { Target = "nope", Swagger = "also-nope", Tests = new TestConfiguration { Authorization = false } });
        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Contains("target", StringComparison.OrdinalIgnoreCase));
    }
}
