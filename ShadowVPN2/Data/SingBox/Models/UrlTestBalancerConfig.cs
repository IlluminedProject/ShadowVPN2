using System.Text.Json.Serialization;

namespace ShadowVPN2.Data.SingBox.Models;

public sealed class UrlTestBalancerConfig {
    [JsonPropertyName("pool")] public int Pool { get; set; }

    [JsonPropertyName("pool_tolerance")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? PoolTolerance { get; set; }

    [JsonPropertyName("sticky_hash")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? StickyHash { get; set; }
}