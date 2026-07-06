using SecurityGate.Core.Models;

namespace SecurityGate.Core.Abstractions;

public interface ISecurityModule
{
    Task<IEnumerable<Finding>> ExecuteAsync(SecurityContext context, CancellationToken cancellationToken);
}
