using SecurityGate.Core.Abstractions;
using SecurityGate.Core.Models;
using Spectre.Console;

namespace SecurityGate.Reporting.Console;

public sealed class ConsoleReportWriter : IReportWriter
{
    public Task WriteAsync(ScanResult result, CancellationToken cancellationToken)
    {
        AnsiConsole.Write(new Rule("[bold]SecurityGate Scan Results[/]").RuleStyle("grey"));
        var grid = new Grid().AddColumn().AddColumn();
        grid.AddRow("Target:", result.Target.ToString());
        grid.AddRow("Endpoints Discovered:", result.EndpointsDiscovered.ToString());
        AnsiConsole.Write(grid);

        foreach (var finding in result.Findings)
        {
            AnsiConsole.Write(new Rule().RuleStyle("grey"));
            AnsiConsole.MarkupLine($"[{ColorFor(finding.Severity)} bold]{finding.Severity}[/]");
            AnsiConsole.MarkupLine($"[bold]{Markup.Escape(finding.Title)}[/]");
            AnsiConsole.MarkupLine(Markup.Escape(finding.Endpoint));
            AnsiConsole.MarkupLine($"Evidence: {Markup.Escape(finding.Evidence)}");
        }

        AnsiConsole.Write(new Rule("[bold]Summary[/]").RuleStyle("grey"));
        AnsiConsole.MarkupLine($"Critical: {result.Critical}");
        AnsiConsole.MarkupLine($"High: {result.High}");
        AnsiConsole.MarkupLine($"Medium: {result.Medium}");
        AnsiConsole.MarkupLine($"Low: {result.Low}");
        return Task.CompletedTask;
    }

    private static string ColorFor(Severity severity) => severity switch
    {
        Severity.Critical => "red",
        Severity.High => "orange1",
        Severity.Medium => "yellow",
        Severity.Low => "blue",
        _ => "grey"
    };
}
