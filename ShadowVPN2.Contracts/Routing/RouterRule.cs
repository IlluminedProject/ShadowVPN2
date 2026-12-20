namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterRule {
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public bool Enabled { get; set; }
    public RouterRuleNodeScope NodeScope { get; set; } = RouterRuleNodeScope.All;
    public List<Guid> NodeIds { get; set; } = [];
    public List<string> Domains { get; set; } = [];
    public List<string> DomainSuffixes { get; set; } = [];
    public List<string> DomainKeywords { get; set; } = [];
    public List<string> DomainRegexes { get; set; } = [];
    public List<string> Protocols { get; set; } = [];
    public List<string> InboundTags { get; set; } = [];
    public List<string> AuthUsers { get; set; } = [];
    public List<string> DestinationCidrs { get; set; } = [];
    public List<RouterDestinationPortRange> DestinationPorts { get; set; } = [];
    public List<RouterNetwork> Networks { get; set; } = [];
    public List<Guid> GeoIpRuleSetIds { get; set; } = [];
    public List<Guid> GeoSiteRuleSetIds { get; set; } = [];
    public List<Guid> CustomRuleSetIds { get; set; } = [];
    public RouterRoute Route { get; set; } = new();
}