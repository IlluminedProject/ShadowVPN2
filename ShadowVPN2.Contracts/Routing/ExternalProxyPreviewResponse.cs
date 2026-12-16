namespace ShadowVPN2.Contracts.Routing;

public sealed class ExternalProxyPreviewResponse {
    public string DetectedFormat { get; set; } = string.Empty;
    public List<ExternalProxyPreviewCandidate> Candidates { get; set; } = [];
    public List<string> Warnings { get; set; } = [];
}