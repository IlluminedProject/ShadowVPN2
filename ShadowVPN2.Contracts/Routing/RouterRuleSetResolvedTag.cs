namespace ShadowVPN2.Contracts.Routing;

public sealed record RouterRuleSetResolvedTag(
    RouterRuleSetSource Source,
    RouterRuleSetTag Tag,
    Guid? ShadowedBySourceId = null,
    string? ShadowedBySourceName = null);