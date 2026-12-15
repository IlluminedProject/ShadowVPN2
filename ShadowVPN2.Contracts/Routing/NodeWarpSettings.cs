namespace ShadowVPN2.Contracts.Routing;

public sealed class NodeWarpSettings {
    public bool Disabled { get; set; }
    public List<WarpScanProtocol>? Protocols { get; set; }
    public WarpPoolSelectionMode? SelectionMode { get; set; }
    public int? PoolSize { get; set; }
    public int? ReserveSize { get; set; }
    public WarpLocationFilter? IngressFilter { get; set; }
    public WarpLocationFilter? EgressFilter { get; set; }
    public string? BindInterface { get; set; }
}