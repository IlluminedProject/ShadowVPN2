namespace ShadowVPN2.Contracts.Routing;

public sealed class ExternalProxyExitTarget : RouterExitTarget {
    public string Protocol { get; set; } = string.Empty;
    public string Endpoint { get; set; } = string.Empty;
    public string? OutboundJson { get; set; }
    public bool HasSecret { get; set; }
    public RouterRuleNodeScope NodeScope { get; set; } = RouterRuleNodeScope.All;
    public List<Guid> NodeIds { get; set; } = [];
}