using Microsoft.Extensions.DependencyInjection;
using SecurityGate.Core.Abstractions;
using SecurityGate.Modules.Authentication;
using SecurityGate.Modules.Authorization;
using SecurityGate.Modules.Disclosure;
using SecurityGate.Modules.Headers;

namespace SecurityGate.Modules;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddSecurityGateModules(this IServiceCollection services, bool authentication, bool authorization, bool headers, bool disclosure)
    {
        if (authentication) services.AddTransient<ISecurityModule, AuthenticationValidationModule>();
        if (authorization) services.AddTransient<ISecurityModule, AuthorizationValidationModule>();
        if (headers) services.AddTransient<ISecurityModule, SecurityHeadersValidationModule>();
        if (disclosure) services.AddTransient<ISecurityModule, InformationDisclosureValidationModule>();
        return services;
    }
}
