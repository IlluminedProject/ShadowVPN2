using ShadowVPN2.Data.SingBox.Models;

namespace ShadowVPN2.Data.SingBox;

public sealed record RouterCompilation(
    IReadOnlyList<OutboundConfig> Outbounds,
    IReadOnlyList<SingBoxRouteRule> Rules,
    IReadOnlyList<InboundConfig> Inbounds,
    IReadOnlyDictionary<string, RouterSelectorDefinition> Selectors,
    IReadOnlyDictionary<Guid, string> ExitOutboundTags,
    IReadOnlyList<SingBoxRuleSetConfig>? RuleSets = null,
    string? Final = null);