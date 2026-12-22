using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Entities.Base;

namespace ShadowVPN2.Entities.Routing;

public sealed class EntityRouterRuleSetIndex : IEntityId {
    public const string DocumentId = "router/ruleset-index";
    public IReadOnlyList<RouterRuleSetSourceStatus> Sources { get; set; } = [];
    public IReadOnlyList<RouterRuleSetArtifact> Artifacts { get; set; } = [];

    // Read fingerprints from indexes written before they were stored on each source status.
    public Dictionary<Guid, string>? SourceFingerprints { get; init; }

    public string Id { get; init; } = DocumentId;
}