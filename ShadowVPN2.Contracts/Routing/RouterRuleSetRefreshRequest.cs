namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRuleSetRefreshRequest {
    public Guid? SourceId { get; init; }
    public bool FailedOnly { get; init; }
}