using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Entities.Routing;

public sealed class RouterConfiguration {
    internal JObject? LegacyStorage { get; set; }

    public bool Enabled { get; set; }
    public int RelayPort { get; set; } = 18080;
    public string DefaultProbeUrl { get; set; } = "https://www.gstatic.com/generate_204";
    public List<RouterExit> Exits { get; set; } = [];
    public List<RouterPolicy> Policies { get; set; } = [];
    public List<RouterNodeTags> NodeTags { get; set; } = [];
    public List<RouterRule> Rules { get; set; } = [];

    [JsonProperty(ObjectCreationHandling = ObjectCreationHandling.Replace)]
    public List<RouterRuleSetSource> RuleSetSources { get; set; } = RouterRuleSetSourceDefaults.Create();

    public List<RouterNodeDefaultRoute> NodeDefaultRoutes { get; set; } = [];
    public RouterRoute DefaultRoute { get; set; } = new();
}