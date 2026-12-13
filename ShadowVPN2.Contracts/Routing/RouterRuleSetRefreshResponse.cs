namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRuleSetRefreshResponse {
    public int Refreshed { get; init; }
    public int Failed { get; init; }
}