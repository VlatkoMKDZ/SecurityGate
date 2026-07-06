using SecurityGate.Configuration.Models;

namespace SecurityGate.Configuration.Validation;

public sealed class SecurityGateConfigurationValidator
{
    public ConfigurationValidationResult Validate(SecurityGateConfiguration configuration)
    {
        var errors = new List<string>();
        if (!Uri.TryCreate(configuration.Target, UriKind.Absolute, out var target) || target.Scheme is not ("http" or "https"))
        {
            errors.Add("target must be an absolute http or https URI.");
        }

        if (!Uri.TryCreate(configuration.Swagger, UriKind.Absolute, out var swagger) || swagger.Scheme is not ("http" or "https"))
        {
            errors.Add("swagger must be an absolute http or https URI.");
        }

        if (configuration.Tests.Authorization && configuration.Tokens.Count < 2)
        {
            errors.Add("authorization tests require at least two role tokens.");
        }

        if (configuration.Tests.Authentication && configuration.Exclusions.Any(string.IsNullOrWhiteSpace))
        {
            errors.Add("exclusions cannot contain empty values.");
        }

        return errors.Count == 0 ? ConfigurationValidationResult.Success : ConfigurationValidationResult.Failure(errors);
    }
}
