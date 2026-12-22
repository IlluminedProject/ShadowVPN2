using System.Text.Json.Serialization;

namespace ShadowVPN2.Contracts.Routing;

public sealed class SingBoxRouteRule {
    [JsonPropertyName("type")] public string? Type { get; set; }
    [JsonPropertyName("mode")] public string? Mode { get; set; }
    [JsonPropertyName("rules")] public List<SingBoxRouteRule>? Rules { get; set; }

    [JsonPropertyName("invert")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool Invert { get; set; }

    [JsonPropertyName("inbound")] public List<string>? Inbound { get; set; }
    [JsonPropertyName("auth_user")] public List<string>? AuthUser { get; set; }
    [JsonPropertyName("domain")] public IReadOnlyList<string>? Domain { get; set; }
    [JsonPropertyName("domain_suffix")] public IReadOnlyList<string>? DomainSuffix { get; set; }
    [JsonPropertyName("domain_keyword")] public IReadOnlyList<string>? DomainKeyword { get; set; }
    [JsonPropertyName("domain_regex")] public IReadOnlyList<string>? DomainRegex { get; set; }
    [JsonPropertyName("protocol")] public List<string>? Protocol { get; set; }
    [JsonPropertyName("ip_cidr")] public IReadOnlyList<string>? IpCidr { get; set; }
    [JsonPropertyName("port_range")] public List<string>? PortRange { get; set; }
    [JsonPropertyName("network")] public List<string>? Network { get; set; }
    [JsonPropertyName("rule_set")] public List<string>? RuleSet { get; set; }
    [JsonPropertyName("action")] public string? Action { get; set; } = "route";
    [JsonPropertyName("outbound")] public string? Outbound { get; set; }
}