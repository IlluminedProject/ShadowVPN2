namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRouteStatus {
    public Guid? RuleId { get; set; }
    public string SelectedOutbound { get; set; } = string.Empty;
    public bool FallbackActive { get; set; }
}