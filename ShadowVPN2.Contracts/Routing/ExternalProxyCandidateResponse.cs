namespace ShadowVPN2.Contracts.Routing;

public sealed record ExternalProxyCandidateResponse(string Name, string Protocol, string Endpoint, string OutboundJson);