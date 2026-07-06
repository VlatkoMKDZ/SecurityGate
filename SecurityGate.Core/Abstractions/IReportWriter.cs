using SecurityGate.Core.Models;

namespace SecurityGate.Core.Abstractions;

public interface IReportWriter
{
    Task WriteAsync(ScanResult result, CancellationToken cancellationToken);
}
