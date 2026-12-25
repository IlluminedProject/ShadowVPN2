using System.Text.Json.Serialization;

namespace ShadowVPN2.Data.SingBox.Models;

public sealed class SelectorOutboundConfig : OutboundConfig {
    [JsonPropertyName("outbounds")] public List<string> Outbounds { get; set; } = [];
    [JsonPropertyName("default")] public string? Default { get; set; }
}