namespace ShadowVPN2.Contracts.Routing;

public sealed record RouterRuleSetSourceStatus {
    public Guid SourceId { get; init; }
    public string SourceName { get; init; } = string.Empty;
    public RouterRuleSetSourceSyncState State { get; init; }
    public DateTimeOffset? LastSyncedAt { get; init; }
    public DateTimeOffset? LastAttemptAt { get; init; }
    public Guid? SyncingNodeId { get; init; }
    public string? SyncingNodeName { get; init; }
    public Guid? LastSucceededNodeId { get; init; }
    public string? LastSucceededNodeName { get; init; }
    public string? Error { get; init; }
    public string? ErrorDetails { get; init; }
    public IReadOnlyList<RouterRuleSetNodeError> NodeErrors { get; init; } = [];
    public DateTimeOffset? NextRetryAt { get; init; }
    public long SyncedGeneration { get; init; }
    public IReadOnlyList<RouterRuleSetTag> Tags { get; init; } = [];
    public bool SupportsAttributes { get; init; }
    public bool SupportsPrebuiltAttributes { get; init; }
    public string? Fingerprint { get; init; }
    public string? SyncFingerprint { get; init; }
}