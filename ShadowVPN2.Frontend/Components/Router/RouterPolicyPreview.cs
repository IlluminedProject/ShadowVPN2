using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Frontend.Components.Router;

internal sealed record RouterPolicyPreview {
    public RouterPolicyPreview(RouterPolicyTierResolution resolution,
        IReadOnlyList<IReadOnlyList<RouterPolicyCandidate>> tiers) {
        Resolution = resolution;
        Tiers = tiers.Select(tier => (IReadOnlyList<RouterPolicyCandidate>)tier
            .DistinctBy(candidate => (candidate.Atomic.Id, candidate.ViaNodeId))
            .ToArray()).ToArray();
    }

    public RouterPolicyTierResolution Resolution { get; }
    public IReadOnlyList<IReadOnlyList<RouterPolicyCandidate>> Tiers { get; }

    public IReadOnlyList<RouterPolicyResolvedAtomic> Excluded {
        get => Resolution.Excluded;
    }
}