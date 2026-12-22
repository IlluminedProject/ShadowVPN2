namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRule {
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public bool Enabled { get; set; }
    public RouterRuleNodeScope NodeScope { get; set; } = RouterRuleNodeScope.All;
    public List<Guid> NodeIds { get; set; } = [];
    public string TargetsText { get; set; } = string.Empty;
    public List<RouterNetwork> Networks { get; set; } = [];
    public List<RouterDestinationPortRange> DestinationPorts { get; set; } = [];
    public List<string> Protocols { get; set; } = [];
    public bool Invert { get; set; }
    public RouterRoute Route { get; set; } = new();
}