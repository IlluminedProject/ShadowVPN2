using System.Text.Json.Serialization;

namespace ShadowVPN2.Data.SingBox.Models;

public sealed class MasqueOutboundConfig : OutboundConfig {
    [JsonPropertyName("server")] public string Server { get; set; } = null!;
    [JsonPropertyName("server_port")] public int ServerPort { get; set; }
    [JsonPropertyName("profile")] public string Profile { get; set; } = "cloudflare";

    [JsonPropertyName("vhttp")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? VHttp { get; set; }

    [JsonPropertyName("private_key")] public string PrivateKey { get; set; } = null!;
    [JsonPropertyName("public_key")] public string PublicKey { get; set; } = null!;

    [JsonPropertyName("ip")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Ip { get; set; }

    [JsonPropertyName("ipv6")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Ipv6 { get; set; }

    [JsonPropertyName("mtu")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? Mtu { get; set; }

    [JsonPropertyName("tls")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ClientTlsConfig? Tls { get; set; }

    [JsonPropertyName("detour")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Detour { get; set; }

    [JsonPropertyName("bind_interface")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? BindInterface { get; set; }

    [JsonPropertyName("inet4_bind_address")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Inet4BindAddress { get; set; }

    [JsonPropertyName("inet6_bind_address")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Inet6BindAddress { get; set; }

    [JsonPropertyName("routing_mark")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public uint? RoutingMark { get; set; }
}