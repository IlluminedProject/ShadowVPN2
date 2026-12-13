using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Data.SingBox;

public sealed class RouterRuntimeState {
    public Guid NodeId { get; init; }
    public IReadOnlyList<RouterExitStatus> Exits { get; init; } = [];
    public IReadOnlyList<RouterRouteStatus> Routes { get; init; } = [];
}