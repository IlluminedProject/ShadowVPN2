using System.Text.Json.Serialization;

namespace ShadowVPN2.Data.SingBox.Models;

public sealed class SingBoxRouteRule {
    [JsonPropertyName("inbound")] public List<string>? Inbound { get; set; }
    [JsonPropertyName("auth_user")] public List<string>? AuthUser { get; set; }
    [JsonPropertyName("domain")] public List<string>? Domain { get; set; }
    [JsonPropertyName("domain_suffix")] public List<string>? DomainSuffix { get; set; }
    [JsonPropertyName("domain_keyword")] public List<string>? DomainKeyword { get; set; }
    [JsonPropertyName("domain_regex")] public List<string>? DomainRegex { get; set; }
    [JsonPropertyName("protocol")] public List<string>? Protocol { get; set; }
    [JsonPropertyName("ip_cidr")] public List<string>? IpCidr { get; set; }
    [JsonPropertyName("port_range")] public List<string>? PortRange { get; set; }
    [JsonPropertyName("network")] public List<string>? Network { get; set; }
    [JsonPropertyName("rule_set")] public List<string>? RuleSet { get; set; }
    [JsonPropertyName("action")] public string Action { get; set; } = "route";
    [JsonPropertyName("outbound")] public string? Outbound { get; set; }
}