namespace ShadowVPN2.Contracts.Routing;

public sealed class LocalWarpExitTarget : RouterExitTarget {
    public List<WarpScanProtocol> Protocols { get; set; } = [];

    public WarpPoolSelectionMode SelectionMode { get; set; } = WarpPoolSelectionMode.Priority;
    public int PoolSize { get; set; } = 3;
    public int ReserveSize { get; set; } = 2;
    public WarpLoadBalanceMode BalanceMode { get; set; } = WarpLoadBalanceMode.Sticky;
    public WarpLocationFilter IngressFilter { get; set; } = new();
    public WarpLocationFilter EgressFilter { get; set; } = new();
    public Guid? RegistrationNodeId { get; set; }

    public static LocalWarpExitTarget CreateDefault() {
        return new LocalWarpExitTarget {
            Protocols = [
                WarpScanProtocol.WireGuard, WarpScanProtocol.AmneziaWg,
                WarpScanProtocol.Masque, WarpScanProtocol.MasqueH2
            ]
        };
    }
}