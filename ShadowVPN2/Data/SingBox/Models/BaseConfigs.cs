using System.Text.Json.Serialization;

namespace ShadowVPN2.Data.SingBox.Models;

[JsonPolymorphic(TypeDiscriminatorPropertyName = "type")]
[JsonDerivedType(typeof(SocksInboundConfig), "socks")]
[JsonDerivedType(typeof(Hysteria2InboundConfig), "hysteria2")]
[JsonDerivedType(typeof(NaiveProxyInboundConfig), "naive")]
public abstract class InboundConfig {
    [JsonPropertyName("tag")] public string Tag { get; set; } = null!;
    [JsonPropertyName("listen")] public string? Listen { get; set; }
    [JsonPropertyName("listen_port")] public int? ListenPort { get; set; }
}

[JsonPolymorphic(TypeDiscriminatorPropertyName = "type")]
[JsonDerivedType(typeof(DirectOutboundConfig), "direct")]
[JsonDerivedType(typeof(Hysteria2OutboundConfig), "hysteria2")]
[JsonDerivedType(typeof(NaiveProxyOutboundConfig), "naive")]
[JsonDerivedType(typeof(SelectorOutboundConfig), "selector")]
[JsonDerivedType(typeof(SocksOutboundConfig), "socks")]
[JsonDerivedType(typeof(MasqueOutboundConfig), "masque")]
[JsonDerivedType(typeof(BlockOutboundConfig), "block")]
[JsonDerivedType(typeof(UrlTestOutboundConfig), "urltest")]
[JsonDerivedType(typeof(FailoverOutboundConfig), "failover")]
[JsonDerivedType(typeof(RawExternalOutboundConfig), "raw-external")]
public abstract class OutboundConfig {
    [JsonPropertyName("tag")] public string Tag { get; set; } = null!;
}

[JsonPolymorphic(TypeDiscriminatorPropertyName = "type")]
[JsonDerivedType(typeof(WireGuardEndpointConfig), "wireguard")]
public abstract class EndpointConfig {
    [JsonPropertyName("tag")] public string Tag { get; set; } = null!;
}

public class InboundTlsConfig {
    [JsonPropertyName("enabled")] public bool Enabled { get; set; }

    [JsonPropertyName("server_name")] public string? ServerName { get; set; }

    [JsonPropertyName("certificates")] public List<InboundTlsCertificateConfig>? Certificates { get; set; }

    [JsonPropertyName("certificate_path")] public string? CertificatePath { get; set; }

    [JsonPropertyName("key_path")] public string? KeyPath { get; set; }

    [JsonPropertyName("certificate")] public List<string>? Certificate { get; set; }

    [JsonPropertyName("key")] public List<string>? Key { get; set; }
}

public class InboundTlsCertificateConfig {
    [JsonPropertyName("certificate_path")] public string? CertificatePath { get; set; }

    [JsonPropertyName("key_path")] public string? KeyPath { get; set; }

    [JsonPropertyName("certificate")] public List<string>? Certificate { get; set; }

    [JsonPropertyName("key")] public List<string>? Key { get; set; }
}