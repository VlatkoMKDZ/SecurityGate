using SecurityGate.Configuration.Models;
using SecurityGate.Core.Models;

namespace SecurityGate.Reporting;

public static class PipelineGate
{
    public static bool ShouldFail(ScanResult result, RuleConfiguration rules) =>
        (rules.FailOnCritical && result.Critical > 0) ||
        (rules.FailOnHigh && result.High > 0) ||
        (rules.FailOnMedium && result.Medium > 0);
}
