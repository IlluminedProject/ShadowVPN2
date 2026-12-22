namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRuleSetSource {
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
    public RouterRuleSetSourceKind Kind { get; set; }
    public string? Url { get; set; }
    public RouterRuleSetSourceFormat Format { get; set; }
    public string? TagPrefix { get; set; }
    public string? TagName { get; set; }
    public string? InlineContent { get; set; }
}