namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRuleSetRefreshResponse {
    public bool Queued { get; init; }
    public int QueuedSources { get; init; }
}