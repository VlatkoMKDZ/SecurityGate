using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SecurityGate.Configuration;
using SecurityGate.Configuration.Models;
using SecurityGate.Core.Abstractions;
using SecurityGate.Core.Discovery;
using SecurityGate.Core.Models;
using SecurityGate.Core.Scanning;
using SecurityGate.Modules;
using SecurityGate.Reporting;
using SecurityGate.Reporting.Console;
using SecurityGate.Reporting.Json;

return await ProgramMain.RunAsync(args, CancellationToken.None).ConfigureAwait(false);

public static class ProgramMain
{
    public static async Task<int> RunAsync(string[] args, CancellationToken cancellationToken)
    {
        if (args.Length == 0 || !string.Equals(args[0], "scan", StringComparison.OrdinalIgnoreCase))
        {
            PrintUsage();
            return 2;
        }

        var parsed = ParseArgs(args.Skip(1).ToArray());
        SecurityGateConfiguration configuration;
        var loader = new SecurityGateConfigurationLoader();
        if (parsed.TryGetValue("config", out var configPath))
        {
            configuration = await loader.LoadAsync(configPath, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            configuration = new SecurityGateConfiguration
            {
                Target = Required(parsed, "target"),
                Swagger = Required(parsed, "swagger"),
                Tests = new TestConfiguration { Authorization = false }
            };
            loader.ValidateOrThrow(configuration);
        }

        using var httpClient = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        var services = new ServiceCollection()
            .AddLogging(builder => builder.AddSimpleConsole(options => options.SingleLine = true).SetMinimumLevel(LogLevel.Information))
            .AddSingleton(httpClient)
            .AddSingleton<IOpenApiDiscoveryEngine, OpenApiDiscoveryEngine>()
            .AddSingleton<SecurityScanner>()
            .AddSingleton<IReportWriter, ConsoleReportWriter>()
            .AddSingleton<IReportWriter>(new JsonReportWriter())
            .AddSecurityGateModules(configuration.Tests.Authentication, configuration.Tests.Authorization, configuration.Tests.Headers, configuration.Tests.Disclosure)
            .BuildServiceProvider();

        var discovery = services.GetRequiredService<IOpenApiDiscoveryEngine>();
        var endpoints = await discovery.DiscoverAsync(new Uri(configuration.Swagger), cancellationToken).ConfigureAwait(false);
        var context = new SecurityContext
        {
            Target = new Uri(configuration.Target),
            Swagger = new Uri(configuration.Swagger),
            Endpoints = endpoints,
            Tokens = configuration.Tokens,
            Options = configuration.ToScanOptions()
        };

        var result = await services.GetRequiredService<SecurityScanner>().ScanAsync(context, cancellationToken).ConfigureAwait(false);
        foreach (var writer in services.GetServices<IReportWriter>())
        {
            await writer.WriteAsync(result, cancellationToken).ConfigureAwait(false);
        }

        return PipelineGate.ShouldFail(result, configuration.Rules) ? 1 : 0;
    }

    private static Dictionary<string, string> ParseArgs(string[] args)
    {
        var parsed = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal)) continue;
            var key = args[i][2..];
            if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal)) throw new ArgumentException($"Missing value for --{key}.");
            parsed[key] = args[++i];
        }
        return parsed;
    }

    private static string Required(Dictionary<string, string> args, string key) => args.TryGetValue(key, out var value) ? value : throw new ArgumentException($"Missing --{key}.");

    private static void PrintUsage() => System.Console.Error.WriteLine("Usage: securitygate scan --config securitygate.yml OR securitygate scan --target https://host --swagger https://host/swagger/v1/swagger.json");
}
