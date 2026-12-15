namespace ShadowVPN2.Contracts.Routing;

public sealed class WarpLocationFilter {
    public WarpLocationFilterMode Mode { get; set; }
    public List<string> Codes { get; set; } = [];
}