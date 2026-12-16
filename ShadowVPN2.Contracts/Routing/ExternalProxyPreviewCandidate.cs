namespace ShadowVPN2.Contracts.Routing;

public sealed class ExternalProxyPreviewCandidate {
    public int Index { get; set; }
    public string SuggestedName { get; set; } = string.Empty;
    public string? SourceTag { get; set; }
    public string Protocol { get; set; } = string.Empty;
    public string? Server { get; set; }
    public int? ServerPort { get; set; }
    public string? Transport { get; set; }
    public string? Security { get; set; }
    public List<string> Warnings { get; set; } = [];
}