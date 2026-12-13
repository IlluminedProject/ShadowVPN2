namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterNodeStatus {
    public Guid NodeId { get; set; }
    public DateTimeOffset? UpdatedAt { get; set; }
    public IReadOnlyList<RouterExitStatus> Exits { get; set; } = [];
    public IReadOnlyList<RouterRouteStatus> Routes { get; set; } = [];
}