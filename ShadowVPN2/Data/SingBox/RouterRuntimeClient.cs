using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;

namespace ShadowVPN2.Data.SingBox;

public sealed class RouterRuntimeClient(SingBoxRuntimeEndpoint endpoint) {
    private readonly HttpClient http = CreateClient(endpoint);

    public async Task<int> ProbeAsync(string tag, string url, int timeoutMilliseconds, CancellationToken ct) {
        var proxy = new WebProxy($"socks5://127.0.0.1:{endpoint.ProbePort}") {
            Credentials = new NetworkCredential(tag, endpoint.Secret)
        };
        using var handler = new SocketsHttpHandler {
            Proxy = proxy,
            UseProxy = true,
            ConnectTimeout = TimeSpan.FromMilliseconds(timeoutMilliseconds)
        };
        using var probeClient = new HttpClient(handler) { Timeout = TimeSpan.FromMilliseconds(timeoutMilliseconds) };
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        var stopwatch = Stopwatch.StartNew();
        using var response = await probeClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        stopwatch.Stop();
        if ((int)response.StatusCode is < 200 or >= 400) {
            throw new HttpRequestException($"Router probe returned HTTP {(int)response.StatusCode}",
                null, response.StatusCode);
        }

        return checked((int)stopwatch.ElapsedMilliseconds);
    }

    public async Task SelectAsync(string tag, string selectedTag, CancellationToken ct) {
        using var response = await http.PutAsJsonAsync($"proxies/{Uri.EscapeDataString(tag)}",
            new SelectorRequest { Name = selectedTag }, ct);
        response.EnsureSuccessStatusCode();
    }

    private static HttpClient CreateClient(SingBoxRuntimeEndpoint endpoint) {
        var client = new HttpClient { BaseAddress = new Uri($"http://{endpoint.Address}/") };
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", endpoint.Secret);
        return client;
    }

    private sealed class SelectorRequest {
        public string Name { get; set; } = null!;
    }
}