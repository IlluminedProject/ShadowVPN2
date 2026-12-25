namespace ShadowVPN2.Contracts.Routing;

public class RouterSettingsDto {
    public bool Enabled { get; set; }
    public int RelayPort { get; set; } = 18080;
    public string DefaultProbeUrl { get; set; } = "https://www.gstatic.com/generate_204";
    public List<RouterExit> Exits { get; set; } = [];
    public List<RouterPolicy> Policies { get; set; } = [];
    public List<RouterNodeTags> NodeTags { get; set; } = [];
    public List<RouterRule> Rules { get; set; } = [];
    public List<RouterRuleSetSource> RuleSetSources { get; set; } = [];
    public List<RouterNodeDefaultRoute> NodeDefaultRoutes { get; set; } = [];
    public RouterRoute DefaultRoute { get; set; } = new();
}