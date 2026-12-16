namespace ShadowVPN2.Data.Routing;

public sealed record ExternalProxyParseResult(
    string DetectedFormat,
    IReadOnlyList<ParsedExternalProxyCandidate> Candidates,
    IReadOnlyList<string> Warnings);