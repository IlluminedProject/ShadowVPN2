namespace ShadowVPN2.Data.Routing;

public sealed record ParsedExternalProxyCandidate(
    string SuggestedName,
    string? SourceTag,
    string Protocol,
    string? Server,
    int? ServerPort,
    string? Transport,
    string? Security,
    string OutboundJson,
    IReadOnlyList<string> Warnings);