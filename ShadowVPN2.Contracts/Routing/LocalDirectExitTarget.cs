namespace ShadowVPN2.Contracts.Routing;

public sealed class LocalDirectExitTarget : RouterExitTarget {
    public string? Inet4BindAddress { get; set; }
    public string? Inet6BindAddress { get; set; }
    public uint? RoutingMark { get; set; }
}