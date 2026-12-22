namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRuleSetTag {
    public string Tag { get; init; } = string.Empty;
    public IReadOnlyList<string> Attributes { get; init; } = [];
    public bool SupportsAttributes { get; init; }
    public bool SupportsPrebuiltAttributes { get; init; }
}