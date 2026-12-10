namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterConfiguration {
    public bool Enabled { get; set; }
    public int RelayPort { get; set; } = 18080;
    public string RelayUsername { get; set; } = string.Empty;
    public string RelayPassword { get; set; } = string.Empty;
    public string DefaultProbeUrl { get; set; } = "https://www.gstatic.com/generate_204";
    public List<RouterExit> Exits { get; set; } = [];
    public List<RouterGroup> Groups { get; set; } = [];
    public List<RouterRule> Rules { get; set; } = [];
    public List<RouterRuleSet> RuleSets { get; set; } = [];
    public RouterRoute DefaultRoute { get; set; } = new();
}