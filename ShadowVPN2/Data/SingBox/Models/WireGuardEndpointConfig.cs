using System.Text.Json.Serialization;

namespace ShadowVPN2.Data.SingBox.Models;

public class WireGuardEndpointConfig : EndpointConfig, IRuntimeManagedConfig {
    [JsonPropertyName("system")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? System { get; set; }

    [JsonPropertyName("name")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Name { get; set; }

    [JsonPropertyName("mtu")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? Mtu { get; set; }

    [JsonPropertyName("address")] public List<string> Address { get; set; } = new();
    [JsonPropertyName("private_key")] public string PrivateKey { get; set; } = null!;
    [JsonPropertyName("listen_port")] public int ListenPort { get; set; }
    [JsonPropertyName("peers")] public List<WireGuardPeer> Peers { get; set; } = new();
    [JsonPropertyName("jc")] public uint? Jc { get; set; }
    [JsonPropertyName("jmin")] public uint? Jmin { get; set; }
    [JsonPropertyName("jmax")] public uint? Jmax { get; set; }
    [JsonPropertyName("s1")] public int? S1 { get; set; }
    [JsonPropertyName("s2")] public int? S2 { get; set; }
    [JsonPropertyName("s3")] public int? S3 { get; set; }
    [JsonPropertyName("s4")] public int? S4 { get; set; }
    [JsonPropertyName("h1")] public string? H1 { get; set; }
    [JsonPropertyName("h2")] public string? H2 { get; set; }
    [JsonPropertyName("h3")] public string? H3 { get; set; }
    [JsonPropertyName("h4")] public string? H4 { get; set; }
    [JsonPropertyName("i1")] public string? I1 { get; set; }
    [JsonPropertyName("i2")] public string? I2 { get; set; }
    [JsonPropertyName("i3")] public string? I3 { get; set; }
    [JsonPropertyName("i4")] public string? I4 { get; set; }
    [JsonPropertyName("i5")] public string? I5 { get; set; }

    [JsonPropertyName("header_protection_key")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? HeaderProtectionKey { get; set; }

    [JsonPropertyName("random_trailers")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? RandomTrailers { get; set; }

    [JsonPropertyName("disable_cookies")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? DisableCookies { get; set; }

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

    IReadOnlySet<string> IRuntimeManagedConfig.RuntimeManagedProperties { get; } =
        new HashSet<string>(StringComparer.Ordinal) { "peers" };
}

public class WireGuardPeer {
    [JsonPropertyName("public_key")] public string PublicKey { get; set; } = null!;

    [JsonPropertyName("allowed_ips")] public List<string> AllowedIps { get; set; } = new();

    [JsonPropertyName("persistent_keepalive_interval")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? PersistentKeepaliveInterval { get; set; }

    [JsonPropertyName("address")] public string? Address { get; set; }

    [JsonPropertyName("port")] public int? Port { get; set; }

    [JsonPropertyName("reserved")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int[]? Reserved { get; set; }
}