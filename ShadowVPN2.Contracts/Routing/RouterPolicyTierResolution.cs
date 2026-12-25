namespace ShadowVPN2.Contracts.Routing;

public sealed record RouterPolicyTierResolution(
    IReadOnlyList<RouterPolicyResolvedAtomic> Included,
    IReadOnlyList<RouterPolicyResolvedAtomic> Excluded);