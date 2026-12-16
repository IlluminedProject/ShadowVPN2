namespace ShadowVPN2.Contracts.Routing;

public sealed class ExternalProxyExitTarget : RouterExitTarget {
    public Guid ExternalProxyId { get; set; }
    public RouterRuleNodeScope NodeScope { get; set; } = RouterRuleNodeScope.All;
    public List<Guid> NodeIds { get; set; } = [];
}