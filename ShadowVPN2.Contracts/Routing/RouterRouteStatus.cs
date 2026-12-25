namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRouteStatus {
    public Guid? RuleId { get; set; }
    public Guid? PolicyId { get; set; }
    public string SelectedOutbound { get; set; } = string.Empty;
    public string? SelectedOutboundName { get; set; }
    public string? ViaNodeName { get; set; }
    public bool FallbackActive { get; set; }
    public int? ActiveTier { get; set; }
    public DateTimeOffset? LastSwitchAt { get; set; }
    public IReadOnlyList<RouterFailoverTierStatus> Tiers { get; set; } = [];
}