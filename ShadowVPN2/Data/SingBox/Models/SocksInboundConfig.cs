using System.Text.Json.Serialization;

namespace ShadowVPN2.Data.SingBox.Models;

public sealed class SocksInboundConfig : InboundConfig {
    [JsonPropertyName("users")] public List<SocksUserConfig> Users { get; set; } = [];
}