namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterNodeDefaultRoute {
    public Guid NodeId { get; set; }
    public RouterRoute Route { get; set; } = new();
}