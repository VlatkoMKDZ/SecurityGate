using System.Net.Http.Headers;
using SecurityGate.Core.Models;

namespace SecurityGate.Modules;

internal static class HttpRequestBuilder
{
    public static HttpRequestMessage Create(SecurityContext context, EndpointModel endpoint, string? token = null)
    {
        var request = new HttpRequestMessage(new HttpMethod(endpoint.Method), BuildUri(context.Target, endpoint.Path));
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.UserAgent.ParseAdd("SecurityGate/1.0");
        if (!string.IsNullOrWhiteSpace(token))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }
        return request;
    }

    public static Uri BuildUri(Uri target, string path)
    {
        var baseUri = target.ToString().TrimEnd('/');
        var relative = path.TrimStart('/');
        return new Uri($"{baseUri}/{relative}");
    }
}
