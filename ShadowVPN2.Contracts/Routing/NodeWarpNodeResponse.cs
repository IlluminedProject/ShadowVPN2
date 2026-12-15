namespace ShadowVPN2.Contracts.Routing;

public sealed record NodeWarpNodeResponse(Guid NodeId, NodeWarpState? State, NodeWarpSettings? Settings);