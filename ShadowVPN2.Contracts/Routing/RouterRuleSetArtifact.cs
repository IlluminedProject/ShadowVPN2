namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRuleSetArtifact {
    public string Tag { get; init; } = string.Empty;
    public Guid SourceId { get; init; }
    public string Sha256 { get; init; } = string.Empty;
    public RouterRuleSetFormat Format { get; init; }
    public long SizeBytes { get; init; }
    public DateTimeOffset UpdatedAt { get; init; }
}