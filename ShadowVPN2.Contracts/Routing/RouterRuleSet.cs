namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRuleSet {
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public RouterRuleSetSource Source { get; set; }
    public string? CatalogName { get; set; }
    public string? Url { get; set; }
    public RouterRuleSetFormat Format { get; set; } = RouterRuleSetFormat.Binary;
}