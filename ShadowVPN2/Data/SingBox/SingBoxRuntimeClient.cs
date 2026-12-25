using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.SingBox.Models;

namespace ShadowVPN2.Data.SingBox;

/// <summary>
///     Typed client for the sing-box Clash API runtime management routes
///     (SPEC 019/152): live replacement of inbound users and WireGuard peers
///     without restarting the instance.
/// </summary>
public sealed class SingBoxRuntimeClient : IDisposable {
    public static readonly JsonSerializerOptions SerializerOptions = new(JsonSerializerDefaults.Web) {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private readonly HttpClient http;
    private readonly ILogger<SingBoxRuntimeClient> logger;

    private SingBoxRuntimeClient(HttpClient http, ILogger<SingBoxRuntimeClient> logger) {
        this.http = http;
        this.logger = logger;
    }

    public SingBoxRuntimeClient(SingBoxRuntimeEndpoint endpoint, ILogger<SingBoxRuntimeClient> logger)
        : this($"http://{endpoint.Address}", endpoint.Secret, logger) {
    }

    public SingBoxRuntimeClient(string baseAddress, string secret, ILogger<SingBoxRuntimeClient> logger)
        : this(CreateHttpClient(baseAddress, secret), logger) {
    }

    public void Dispose() {
        http.Dispose();
    }

    private static HttpClient CreateHttpClient(string baseAddress, string? secret) {
        var client = new HttpClient { BaseAddress = new Uri(baseAddress) };
        if (!string.IsNullOrEmpty(secret))
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", secret);
        return client;
    }

    public async Task<IReadOnlyList<RuntimeUserDto>> GetInboundUsersAsync(string tag, CancellationToken ct = default) {
        using var response = await http.GetAsync($"runtime/inbounds/{Uri.EscapeDataString(tag)}/users", ct);
        await EnsureSuccessAsync(response, ct);
        var payload = await response.Content.ReadFromJsonAsync<UsersResponse>(SerializerOptions, ct);
        return payload?.Users ?? [];
    }

    public async Task<IReadOnlyList<RuntimeUserDto>> ReplaceInboundUsersAsync(string tag,
        IReadOnlyList<RuntimeUserDto> users, CancellationToken ct = default) {
        using var response = await http.PutAsJsonAsync($"runtime/inbounds/{Uri.EscapeDataString(tag)}/users",
            new UsersResponse { Users = users.ToList() }, SerializerOptions, ct);
        await EnsureSuccessAsync(response, ct);
        var payload = await response.Content.ReadFromJsonAsync<UsersResponse>(SerializerOptions, ct);
        return payload?.Users ?? [];
    }

    public async Task<IReadOnlyList<WireGuardPeerDto>>
        GetEndpointPeersAsync(string tag, CancellationToken ct = default) {
        using var response = await http.GetAsync($"runtime/endpoints/{Uri.EscapeDataString(tag)}/peers", ct);
        await EnsureSuccessAsync(response, ct);
        var payload = await response.Content.ReadFromJsonAsync<PeersResponse>(SerializerOptions, ct);
        return payload?.Peers ?? [];
    }

    public async Task<IReadOnlyList<WireGuardPeerDto>> ReplaceEndpointPeersAsync(string tag,
        IReadOnlyList<WireGuardPeerDto> peers, CancellationToken ct = default) {
        using var response = await http.PutAsJsonAsync($"runtime/endpoints/{Uri.EscapeDataString(tag)}/peers",
            new PeersResponse { Peers = peers.ToList() }, SerializerOptions, ct);
        await EnsureSuccessAsync(response, ct);
        var payload = await response.Content.ReadFromJsonAsync<PeersResponse>(SerializerOptions, ct);
        return payload?.Peers ?? [];
    }

    public async Task PutOutboundAsync(OutboundConfig outbound, CancellationToken ct) {
        HttpContent content;
        if (outbound is RawExternalOutboundConfig raw) {
            var obj = JsonNode.Parse(raw.RawJson) as JsonObject
                      ?? throw new JsonException("External proxy outbound must be a JSON object");
            obj["tag"] = raw.Tag;
            content = new StringContent(obj.ToJsonString(SerializerOptions), Encoding.UTF8, "application/json");
        }
        else {
            content = JsonContent.Create(outbound, options: SingBoxService.SerializerOptions);
        }

        using var request = new HttpRequestMessage(HttpMethod.Put,
            $"runtime/outbounds/{Uri.EscapeDataString(outbound.Tag)}") { Content = content };
        using var response = await http.SendAsync(request, ct);
        await EnsureSuccessAsync(response, ct);
    }

    public async Task DeleteOutboundAsync(string tag, CancellationToken ct) {
        using var response = await http.DeleteAsync($"runtime/outbounds/{Uri.EscapeDataString(tag)}", ct);
        await EnsureSuccessAsync(response, ct);
    }

    public async Task PutEndpointAsync(EndpointConfig endpoint, CancellationToken ct) {
        using var request = new HttpRequestMessage(HttpMethod.Put,
            $"runtime/endpoints/{Uri.EscapeDataString(endpoint.Tag)}") {
            Content = JsonContent.Create<EndpointConfig>(endpoint, options: SingBoxService.SerializerOptions)
        };
        using var response = await http.SendAsync(request, ct);
        await EnsureSuccessAsync(response, ct);
    }

    public async Task DeleteEndpointAsync(string tag, CancellationToken ct) {
        using var response = await http.DeleteAsync($"runtime/endpoints/{Uri.EscapeDataString(tag)}", ct);
        await EnsureSuccessAsync(response, ct);
    }

    public async Task PutRuleSetAsync(string tag, RouterRuleSetFormat format,
        ReadOnlyMemory<byte> payload, CancellationToken ct = default) {
        using var request = new HttpRequestMessage(HttpMethod.Put,
            $"runtime/rule-sets/{Uri.EscapeDataString(tag)}") {
            Content = new ByteArrayContent(payload.ToArray())
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue(format == RouterRuleSetFormat.Binary
            ? "application/octet-stream"
            : "application/json");
        using var response = await http.SendAsync(request, ct);
        await EnsureSuccessAsync(response, ct);
    }

    public async Task DeleteRuleSetAsync(string tag, CancellationToken ct = default) {
        using var response = await http.DeleteAsync($"runtime/rule-sets/{Uri.EscapeDataString(tag)}", ct);
        await EnsureSuccessAsync(response, ct);
    }

    public async Task<IReadOnlyList<RuntimeFailoverSnapshotDto>> GetFailoversAsync(CancellationToken ct = default) {
        using var response = await http.GetAsync("runtime/outbounds/failover", ct);
        await EnsureSuccessAsync(response, ct);
        var payload = await response.Content.ReadFromJsonAsync<RuntimeFailoversResponse>(SerializerOptions, ct);
        return payload?.Failovers ?? [];
    }

    public async Task PutFailoversAsync(IReadOnlyList<FailoverOutboundConfig> failovers,
        CancellationToken ct = default) {
        using var response = await http.PutAsJsonAsync("runtime/outbounds/failover",
            new RuntimeFailoversRequest { Failovers = failovers }, SingBoxService.SerializerOptions, ct);
        await EnsureSuccessAsync(response, ct);
    }

    public async Task DeleteFailoverAsync(string tag, CancellationToken ct = default) {
        using var response = await http.DeleteAsync($"runtime/outbounds/failover/{Uri.EscapeDataString(tag)}", ct);
        await EnsureSuccessAsync(response, ct);
    }

    public async Task PutRouteAsync(IReadOnlyList<SingBoxRouteRule> rules, string finalOutbound,
        CancellationToken ct = default) {
        using var response = await http.PutAsJsonAsync("runtime/route",
            new RuntimeRouteRequest { Rules = rules, Final = finalOutbound }, SerializerOptions, ct);
        await EnsureSuccessAsync(response, ct);
    }

    private async Task EnsureSuccessAsync(HttpResponseMessage response, CancellationToken ct) {
        if (response.IsSuccessStatusCode) return;
        var body = await response.Content.ReadAsStringAsync(ct);
        logger.LogWarning("sing-box runtime API returned {StatusCode}: {Body}", (int)response.StatusCode, body);
        throw new SingBoxRuntimeException($"runtime API returned {(int)response.StatusCode}: {body}");
    }

    public sealed class SingBoxRuntimeException(string message) : Exception(message);

    private sealed class RuntimeFailoversRequest {
        [JsonPropertyName("failovers")] public IReadOnlyList<FailoverOutboundConfig> Failovers { get; init; } = [];
    }

    private sealed class RuntimeFailoversResponse {
        [JsonPropertyName("failovers")] public List<RuntimeFailoverSnapshotDto> Failovers { get; init; } = [];
    }

    private sealed class RuntimeRouteRequest {
        [JsonPropertyName("rules")] public IReadOnlyList<SingBoxRouteRule> Rules { get; init; } = [];
        [JsonPropertyName("final")] public string Final { get; init; } = null!;
    }

    public sealed class UsersResponse {
        [JsonPropertyName("users")] public List<RuntimeUserDto> Users { get; set; } = [];
    }

    public sealed class PeersResponse {
        [JsonPropertyName("peers")] public List<WireGuardPeerDto> Peers { get; set; } = [];
    }
}

public sealed class RuntimeUserDto {
    [JsonPropertyName("username")] public string Username { get; set; } = null!;
    [JsonPropertyName("password")] public string? Password { get; set; }
}

public sealed class WireGuardPeerDto {
    [JsonPropertyName("public_key")] public string PublicKey { get; set; } = null!;
    [JsonPropertyName("allowed_ips")] public List<string> AllowedIps { get; set; } = [];

    [JsonPropertyName("persistent_keepalive_interval")]
    public int? PersistentKeepaliveInterval { get; set; }

    [JsonPropertyName("address")] public string? Address { get; set; }
    [JsonPropertyName("port")] public int? Port { get; set; }
    [JsonPropertyName("pre_shared_key")] public string? PreSharedKey { get; set; }
    [JsonPropertyName("reserved")] public List<int>? Reserved { get; set; }
}

public sealed class RuntimeFailoverSnapshotDto {
    [JsonPropertyName("tag")] public string Tag { get; set; } = string.Empty;
    [JsonPropertyName("runtime")] public bool Runtime { get; set; }
    [JsonPropertyName("selected")] public string? Selected { get; set; }
    [JsonPropertyName("active_tier")] public int? ActiveTier { get; set; }
    [JsonPropertyName("fallback_active")] public bool FallbackActive { get; set; }
    [JsonPropertyName("last_switch_at")] public DateTimeOffset? LastSwitchAt { get; set; }
    [JsonPropertyName("tiers")] public List<RuntimeFailoverTierSnapshotDto> Tiers { get; set; } = [];
}

public sealed class RuntimeFailoverTierSnapshotDto {
    [JsonPropertyName("index")] public int Index { get; set; }
    [JsonPropertyName("mode")] public string Mode { get; set; } = string.Empty;
    [JsonPropertyName("outbounds")] public List<RuntimeFailoverCandidateSnapshotDto> Outbounds { get; set; } = [];
    [JsonPropertyName("candidates")] public List<RuntimeFailoverCandidateSnapshotDto> Candidates { get; set; } = [];
}

public sealed class RuntimeFailoverCandidateSnapshotDto {
    [JsonPropertyName("tag")] public string Tag { get; set; } = string.Empty;
    [JsonPropertyName("status")] public string Status { get; set; } = string.Empty;
    [JsonPropertyName("delay_ms")] public int? DelayMilliseconds { get; set; }

    [JsonPropertyName("consecutive_fails")]
    public int ConsecutiveFails { get; set; }

    [JsonPropertyName("consecutive_successes")]
    public int ConsecutiveSuccesses { get; set; }

    [JsonPropertyName("last_check_at")] public DateTimeOffset? LastCheckAt { get; set; }
    [JsonPropertyName("last_error")] public string? LastError { get; set; }
}