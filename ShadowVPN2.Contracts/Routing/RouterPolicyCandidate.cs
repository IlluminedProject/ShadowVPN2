namespace ShadowVPN2.Contracts.Routing;

public sealed record RouterPolicyCandidate(RouterPolicyResolvedAtomic Atomic, Guid? ViaNodeId);