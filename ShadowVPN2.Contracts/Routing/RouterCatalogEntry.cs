namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterCatalogEntry {
    public required string Name { get; init; }
    public required RouterRuleSetSource Source { get; init; }
}