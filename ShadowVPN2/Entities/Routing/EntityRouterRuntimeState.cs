using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Entities.Base;

namespace ShadowVPN2.Entities.Routing;

public sealed class EntityRouterRuntimeState : IEntityId {
    public required Guid NodeId { get; init; }
    public DateTimeOffset UpdatedAt { get; set; }
    public IReadOnlyList<RouterExitStatus> Exits { get; set; } = [];
    public IReadOnlyList<RouterRouteStatus> Routes { get; set; } = [];
    public required string Id { get; init; }
}