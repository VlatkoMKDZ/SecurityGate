namespace SecurityGate.Core.Models;

public sealed class ScanResult
{
    public required Uri Target { get; init; }
    public required int EndpointsDiscovered { get; init; }
    public required IReadOnlyCollection<Finding> Findings { get; init; }

    public int Critical => Count(Severity.Critical);
    public int High => Count(Severity.High);
    public int Medium => Count(Severity.Medium);
    public int Low => Count(Severity.Low);
    public int Informational => Count(Severity.Informational);
    private int Count(Severity severity) => Findings.Count(f => f.Severity == severity);
}
