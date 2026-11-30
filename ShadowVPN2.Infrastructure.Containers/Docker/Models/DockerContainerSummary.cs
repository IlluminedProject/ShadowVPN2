using System.Text.Json.Serialization;

namespace ShadowVPN2.Infrastructure.Containers.Docker.Models;

public sealed class DockerContainerSummary {
    [JsonPropertyName("ImageID")] public required string ImageId { get; init; }
}