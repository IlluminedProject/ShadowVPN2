using System.Net.Http.Headers;
using System.Text.Json.Serialization;

namespace ShadowVPN2.Data.SingBox;

public sealed class RouterRuntimeClient(SingBoxRuntimeEndpoint endpoint) {
    private readonly HttpClient http = CreateClient(endpoint);

    public async Task<int> ProbeAsync(string tag, string url, int timeoutMilliseconds, CancellationToken ct) {
        using var response =
            await http.GetAsync(
                $"proxies/{Uri.EscapeDataString(tag)}/delay?url={Uri.EscapeDataString(url)}&timeout={timeoutMilliseconds}",
                ct);
        response.EnsureSuccessStatusCode();
        var result = await response.Content.ReadFromJsonAsync<DelayResponse>(ct)
                     ?? throw new InvalidOperationException("Clash API returned an empty delay response");
        return result.Delay;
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

    private sealed class DelayResponse {
        [JsonPropertyName("delay")] public int Delay { get; set; }
    }

    private sealed class SelectorRequest {
        [JsonPropertyName("name")] public string Name { get; set; } = null!;
    }
}