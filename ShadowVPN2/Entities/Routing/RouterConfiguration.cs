using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Entities.Routing;

public sealed class RouterConfiguration {
    public bool Enabled { get; set; }
    public int RelayPort { get; set; } = 18080;
    public string DefaultProbeUrl { get; set; } = "https://www.gstatic.com/generate_204";
    public List<RouterExit> Exits { get; set; } = [];
    public List<RouterGroup> Groups { get; set; } = [];
    public List<RouterRule> Rules { get; set; } = [];
    public List<RouterRuleSet> RuleSets { get; set; } = [];
    public List<RouterNodeDefaultRoute> NodeDefaultRoutes { get; set; } = [];
    public RouterRoute DefaultRoute { get; set; } = new();
}