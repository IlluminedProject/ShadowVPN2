using System.Text.Json.Serialization;

namespace ShadowVPN2.Data.SingBox.Models;

public sealed class FailoverOutboundConfig : OutboundConfig {
    [JsonPropertyName("tiers")] public List<FailoverTierConfig> Tiers { get; set; } = [];

    [JsonPropertyName("fallback")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Fallback { get; set; }

    [JsonPropertyName("url")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Url { get; set; }

    [JsonPropertyName("interval")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Interval { get; set; }

    [JsonPropertyName("timeout")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Timeout { get; set; }

    [JsonPropertyName("tolerance")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? Tolerance { get; set; }

    [JsonPropertyName("fail_threshold")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? FailThreshold { get; set; }

    [JsonPropertyName("recover_threshold")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? RecoverThreshold { get; set; }

    [JsonPropertyName("reactive_failover")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? ReactiveFailover { get; set; }

    [JsonPropertyName("idle_timeout")] public string IdleTimeout { get; set; } = "30m";

    [JsonPropertyName("interrupt_exist_connections")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? InterruptExistConnections { get; set; }
}

public sealed class FailoverTierConfig {
    [JsonPropertyName("mode")] public string Mode { get; set; } = "urltest";
    [JsonPropertyName("outbounds")] public List<string> Outbounds { get; set; } = [];
}