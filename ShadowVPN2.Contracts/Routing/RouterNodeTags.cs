namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterNodeTags {
    public Guid NodeId { get; set; }
    public List<string> Tags { get; set; } = [];
}