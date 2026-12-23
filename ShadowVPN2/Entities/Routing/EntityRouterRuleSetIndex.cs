using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Entities.Base;

namespace ShadowVPN2.Entities.Routing;

public sealed class EntityRouterRuleSetIndex : IEntityId {
    public const string DocumentId = "router/ruleset-index";
    public IReadOnlyList<RouterRuleSetSourceStatus> Sources { get; set; } = [];
    public IReadOnlyList<RouterRuleSetArtifact> Artifacts { get; set; } = [];

    public long RefreshGeneration { get; set; }
    public long ContentGeneration { get; set; }
    public Dictionary<Guid, long> SourceRefreshGenerations { get; set; } = [];
    public Dictionary<Guid, RouterRuleSetSourceLease> Leases { get; set; } = [];
    public Dictionary<Guid, RouterRuleSetAttempt> Attempts { get; set; } = [];
    public IReadOnlyDictionary<string, string> BlobIds { get; set; } = new Dictionary<string, string>();

    // Read fingerprints from indexes written before they were stored on each source status.
    public Dictionary<Guid, string>? SourceFingerprints { get; set; }

    public string Id { get; init; } = DocumentId;

    internal void Apply(EntityRouterRuleSetIndex next) {
        Sources = next.Sources;
        Artifacts = next.Artifacts;
        RefreshGeneration = next.RefreshGeneration;
        ContentGeneration = next.ContentGeneration;
        SourceRefreshGenerations = next.SourceRefreshGenerations;
        Leases = next.Leases;
        Attempts = next.Attempts;
        BlobIds = next.BlobIds;
        SourceFingerprints = next.SourceFingerprints;
    }
}