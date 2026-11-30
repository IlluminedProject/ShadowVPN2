namespace ShadowVPN2.Infrastructure.Containers.Docker.Models;

public sealed class DockerImageSummary {
    public required string Id { get; init; }
    public string[]? RepoTags { get; init; }
    public string[]? RepoDigests { get; init; }
    public Dictionary<string, string>? Labels { get; init; }
}