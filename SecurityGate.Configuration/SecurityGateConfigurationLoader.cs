using SecurityGate.Configuration.Models;
using SecurityGate.Configuration.Validation;
using SecurityGate.Core.Models;
using YamlDotNet.Core;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace SecurityGate.Configuration;

public sealed class SecurityGateConfigurationLoader
{
    private readonly SecurityGateConfigurationValidator _validator = new();

    public async Task<SecurityGateConfiguration> LoadAsync(string filePath, CancellationToken cancellationToken)
    {
        await using var stream = File.OpenRead(filePath);
        using var reader = new StreamReader(stream);
        var yaml = await reader.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
        var deserializer = new DeserializerBuilder()
            .WithNamingConvention(CamelCaseNamingConvention.Instance)
            .WithTypeConverter(new SeverityYamlConverter())
            .Build();
        var configuration = deserializer.Deserialize<SecurityGateConfiguration>(yaml) ?? new SecurityGateConfiguration();
        ValidateOrThrow(configuration);
        return configuration;
    }

    public void ValidateOrThrow(SecurityGateConfiguration configuration)
    {
        var result = _validator.Validate(configuration);
        if (!result.IsValid)
        {
            throw new InvalidOperationException("Invalid SecurityGate configuration: " + string.Join(" ", result.Errors));
        }
    }

    private sealed class SeverityYamlConverter : IYamlTypeConverter
    {
        public bool Accepts(Type type) => type == typeof(Severity);
        public object ReadYaml(YamlDotNet.Core.IParser parser, Type type, ObjectDeserializer rootDeserializer)
        {
            var scalar = parser.Consume<YamlDotNet.Core.Events.Scalar>();
            return Enum.Parse<Severity>(scalar.Value, ignoreCase: true);
        }
        public void WriteYaml(YamlDotNet.Core.IEmitter emitter, object? value, Type type, ObjectSerializer serializer) => serializer(value?.ToString());
    }
}

public static class ConfigurationMapper
{
    public static ScanOptions ToScanOptions(this SecurityGateConfiguration configuration) => new()
    {
        ExcludedEndpoints = configuration.Exclusions,
        HeaderSeverity = configuration.HeaderSeverity,
        RoleAccessRules = configuration.RoleAccess.ToDictionary(k => k.Key, v => (IReadOnlyCollection<string>)v.Value, StringComparer.OrdinalIgnoreCase)
    };
}
