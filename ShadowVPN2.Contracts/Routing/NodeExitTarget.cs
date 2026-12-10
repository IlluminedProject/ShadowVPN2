namespace ShadowVPN2.Contracts.Routing;

public sealed class NodeExitTarget : RouterExitTarget {
    public Guid NodeId { get; set; }
}