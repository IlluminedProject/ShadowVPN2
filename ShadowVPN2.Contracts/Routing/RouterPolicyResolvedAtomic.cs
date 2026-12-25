namespace ShadowVPN2.Contracts.Routing;

public sealed record RouterPolicyResolvedAtomic(Guid Id, RouterExit? Exit, IReadOnlyList<string> Tags);