using System.Text.Json.Serialization;

namespace ShadowVPN2.Data.SingBox.Models;

public sealed class SocksOutboundConfig : OutboundConfig {
    [JsonPropertyName("server")] public string Server { get; set; } = null!;
    [JsonPropertyName("server_port")] public int ServerPort { get; set; }
    [JsonPropertyName("username")] public string? Username { get; set; }
    [JsonPropertyName("password")] public string? Password { get; set; }
    [JsonPropertyName("network")] public List<string> Network { get; set; } = ["tcp", "udp"];
    [JsonPropertyName("bind_interface")] public string? BindInterface { get; set; }
}