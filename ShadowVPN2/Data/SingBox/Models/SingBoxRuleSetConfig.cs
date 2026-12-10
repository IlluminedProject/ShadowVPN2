using System.Text.Json.Serialization;

namespace ShadowVPN2.Data.SingBox.Models;

public sealed class SingBoxRuleSetConfig {
    [JsonPropertyName("type")] public string Type { get; set; } = "local";
    [JsonPropertyName("tag")] public string Tag { get; set; } = null!;
    [JsonPropertyName("format")] public string Format { get; set; } = null!;
    [JsonPropertyName("path")] public string Path { get; set; } = null!;
}