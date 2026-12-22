namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRuleSetIndexResponse {
    public IReadOnlyList<RouterRuleSetSourceStatus> Sources { get; init; } = [];
    public IReadOnlyList<RouterRuleSetArtifact> Artifacts { get; init; } = [];
}