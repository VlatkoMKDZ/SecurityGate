using Microsoft.Extensions.Logging;
using SecurityGate.Core.Abstractions;
using SecurityGate.Core.Models;

namespace SecurityGate.Core.Scanning;

public sealed class SecurityScanner
{
    private readonly IEnumerable<ISecurityModule> _modules;
    private readonly ILogger<SecurityScanner> _logger;

    public SecurityScanner(IEnumerable<ISecurityModule> modules, ILogger<SecurityScanner> logger)
    {
        _modules = modules;
        _logger = logger;
    }

    public async Task<ScanResult> ScanAsync(SecurityContext context, CancellationToken cancellationToken)
    {
        var findings = new List<Finding>();
        foreach (var module in _modules)
        {
            _logger.LogInformation("Executing security module {ModuleName}", module.GetType().Name);
            var moduleFindings = await module.ExecuteAsync(context, cancellationToken).ConfigureAwait(false);
            findings.AddRange(moduleFindings);
        }

        return new ScanResult
        {
            Target = context.Target,
            EndpointsDiscovered = context.Endpoints.Count,
            Findings = findings.OrderBy(f => f.Severity).ThenBy(f => f.Endpoint, StringComparer.OrdinalIgnoreCase).ToArray()
        };
    }
}
