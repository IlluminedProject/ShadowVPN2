using System.Text.Json.Serialization;

namespace ShadowVPN2.Data.SingBox.Models;

public class DirectOutboundConfig : OutboundConfig {
    [JsonPropertyName("inet4_bind_address")]
    public string? Inet4BindAddress { get; set; }

    [JsonPropertyName("inet6_bind_address")]
    public string? Inet6BindAddress { get; set; }

    [JsonPropertyName("routing_mark")] public uint? RoutingMark { get; set; }
}