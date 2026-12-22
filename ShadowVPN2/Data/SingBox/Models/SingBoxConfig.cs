using System.Text.Json.Serialization;
using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Data.SingBox.Models;

public class SingBoxConfig {
    [JsonPropertyName("log")] public SingBoxLogConfig Log { get; set; } = new();

    [JsonPropertyName("dns")] public SingBoxDnsConfig Dns { get; set; } = new();

    [JsonPropertyName("endpoints")] public List<EndpointConfig> Endpoints { get; set; } = new();

    [JsonPropertyName("inbounds")] public List<InboundConfig> Inbounds { get; set; } = new();

    [JsonPropertyName("outbounds")] public List<OutboundConfig> Outbounds { get; set; } = new();

    [JsonPropertyName("route")] public SingBoxRouteConfig? Route { get; set; }

    [JsonPropertyName("experimental")] public SingBoxExperimentalConfig? Experimental { get; set; }
}

public class SingBoxDnsConfig {
    [JsonPropertyName("servers")]
    public List<SingBoxDnsServerConfig> Servers { get; set; } = new() {
        new SingBoxDnsServerConfig { Type = "local" }
    };
}

public class SingBoxDnsServerConfig {
    [JsonPropertyName("type")] public string Type { get; set; } = "local";
}

public class SingBoxLogConfig {
    [JsonPropertyName("level")] public string Level { get; set; } = "info";
}

public class SingBoxRouteConfig {
    [JsonPropertyName("rules")] public List<SingBoxRouteRule> Rules { get; set; } = [];
    [JsonPropertyName("rule_set")] public List<SingBoxRuleSetConfig> RuleSet { get; set; } = [];
    [JsonPropertyName("final")] public string? Final { get; set; }
}