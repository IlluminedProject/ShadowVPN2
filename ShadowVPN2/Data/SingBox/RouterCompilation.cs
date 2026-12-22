using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.SingBox.Models;

namespace ShadowVPN2.Data.SingBox;

public sealed record RouterCompilation(
    IReadOnlyList<OutboundConfig> Outbounds,
    IReadOnlyList<EndpointConfig> Endpoints,
    IReadOnlyList<SingBoxRouteRule> Rules,
    IReadOnlyList<InboundConfig> Inbounds,
    IReadOnlyList<SelectorOutboundConfig> Selectors,
    IReadOnlyDictionary<string, RouterSelectorDefinition> SelectorDefinitions,
    IReadOnlyDictionary<Guid, string> ExitOutboundTags,
    IReadOnlyList<RouterRuntimeRuleSet> RuleSets,
    string? Final = null);