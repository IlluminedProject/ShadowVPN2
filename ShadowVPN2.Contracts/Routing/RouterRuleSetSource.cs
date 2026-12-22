namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRuleSetSource {
    public Guid Id { get; set; } = Guid.NewGuid();
    public string? Name { get; set; }
    public bool Enabled { get; set; } = true;
    public RouterRuleSetSourceKind Kind { get; set; }
    public string? Url { get; set; }
    public RouterRuleSetSourceFormat Format { get; set; }
    public string? TagPrefix { get; set; }
    public string? TagName { get; set; }
    public string? InlineContent { get; set; }

    public string? GetNamePlaceholder() {
        return RouterRuleSetSourceFormats.IsCollection(this) ? TagPrefix : TagName;
    }

    public string GetDisplayName() {
        return !string.IsNullOrWhiteSpace(Name) ? Name :
            GetNamePlaceholder() is { } tag && !string.IsNullOrWhiteSpace(tag) ? tag : "Rule-set source";
    }
}