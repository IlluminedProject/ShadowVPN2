namespace ShadowVPN2.Contracts.Routing;

public sealed class WarpMasqueExitTarget : RouterExitTarget {
    public Guid NodeId { get; set; }
    public Guid AccountId { get; set; }
    public string EndpointAddress { get; set; } = string.Empty;
    public int EndpointPort { get; set; }
    public int? Mtu { get; set; }
    public WarpMasqueHttpVersion HttpVersion { get; set; } = WarpMasqueHttpVersion.Auto;
    public string? ServerName { get; set; }
    public Guid? DetourExitId { get; set; }
    public string? Inet4BindAddress { get; set; }
    public string? Inet6BindAddress { get; set; }
    public uint? RoutingMark { get; set; }
}