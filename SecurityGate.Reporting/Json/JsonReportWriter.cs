using System.Text.Json;
using SecurityGate.Core.Abstractions;
using SecurityGate.Core.Models;

namespace SecurityGate.Reporting.Json;

public sealed class JsonReportWriter : IReportWriter
{
    private readonly string _path;
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    public JsonReportWriter(string path = "securitygate-report.json") => _path = path;

    public async Task WriteAsync(ScanResult result, CancellationToken cancellationToken)
    {
        var report = new
        {
            critical = result.Critical,
            high = result.High,
            medium = result.Medium,
            low = result.Low,
            informational = result.Informational,
            findings = result.Findings
        };
        await using var stream = File.Create(_path);
        await JsonSerializer.SerializeAsync(stream, report, Options, cancellationToken).ConfigureAwait(false);
    }
}
