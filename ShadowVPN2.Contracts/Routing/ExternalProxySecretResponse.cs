namespace ShadowVPN2.Contracts.Routing;

public sealed record ExternalProxySecretResponse(Guid ExitId, string Protocol, string Endpoint, string OutboundJson);