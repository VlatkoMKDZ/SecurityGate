using System.Net;

namespace SecurityGate.Tests;

internal sealed class StubHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;

    public StubHandler(string body, int statusCode = 200) : this(_ => new HttpResponseMessage((HttpStatusCode)statusCode) { Content = new StringContent(body) }) { }
    public StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) => _responder = responder;

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => Task.FromResult(_responder(request));
}
