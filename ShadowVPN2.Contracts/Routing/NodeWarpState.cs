namespace ShadowVPN2.Contracts.Routing;

public sealed class NodeWarpState {
    public NodeWarpPhase Phase { get; set; }
    public DateTimeOffset? LastScanAt { get; set; }
    public DateTimeOffset? LastPoolSwapAt { get; set; }
    public string? LastError { get; set; }
    public List<Guid> AccountIds { get; set; } = [];
    public WarpAmneziaWgOptions? DiscoveredAmneziaWg { get; set; }
    public string? DiscoveredMasqueSni { get; set; }
    public string? DiscoveredMasqueH2Sni { get; set; }
    public List<NodeWarpLocationCount> SeenIngressColocations { get; set; } = [];
    public List<NodeWarpLocationCount> SeenEgressCountries { get; set; } = [];
    public List<NodeWarpPoolSlot> ActivePool { get; set; } = [];
    public List<WarpScanEndpoint> RecentCandidates { get; set; } = [];
}