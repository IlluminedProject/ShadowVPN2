namespace ShadowVPN2.Contracts.Routing;

public sealed class ExternalProxyImportRequest {
    public string? Name { get; set; }
    public string Input { get; set; } = string.Empty;
    public int? CandidateIndex { get; set; }
}