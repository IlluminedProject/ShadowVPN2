namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRuleSetSourceStatus {
    public Guid SourceId { get; init; }
    public string SourceName { get; init; } = string.Empty;
    public DateTimeOffset? LastSyncedAt { get; init; }
    public string? Error { get; init; }
    public IReadOnlyList<RouterRuleSetTag> Tags { get; init; } = [];
    public bool SupportsAttributes { get; init; }
    public bool SupportsPrebuiltAttributes { get; init; }
    public string? Fingerprint { get; init; }
}