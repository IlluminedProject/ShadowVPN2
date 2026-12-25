using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.SingBox.Models;

namespace ShadowVPN2.Data.SingBox;

public sealed record RouterFailoverTarget(Guid? RuleId, Guid? PolicyId, string OutboundTag, bool FallbackActive);

public sealed record RouterOutboundDisplay(string Name, string? ViaNodeName);

public sealed record RouterCompilation(
    IReadOnlyList<OutboundConfig> Outbounds,
    IReadOnlyList<EndpointConfig> Endpoints,
    IReadOnlyList<SingBoxRouteRule> Rules,
    IReadOnlyList<InboundConfig> Inbounds,
    IReadOnlyList<FailoverOutboundConfig> Failovers,
    IReadOnlyDictionary<Guid, string> ExitOutboundTags,
    IReadOnlyList<RouterRuntimeRuleSet> RuleSets,
    string? Final = null,
    IReadOnlyList<RouterFailoverTarget>? Targets = null,
    IReadOnlyDictionary<string, RouterOutboundDisplay>? OutboundDisplays = null) {
    public IReadOnlyList<RouterFailoverTarget> Targets { get; init; } = Targets ?? [];

    public IReadOnlyDictionary<string, RouterOutboundDisplay> OutboundDisplays { get; init; } =
        OutboundDisplays ?? new Dictionary<string, RouterOutboundDisplay>(StringComparer.Ordinal);
}