namespace ShadowVPN2.Entities.Routing;

public sealed record RouterRuleSetSourceLease(
    Guid NodeId,
    string NodeName,
    DateTimeOffset ExpiresAt,
    long Generation,
    string Fingerprint,
    Guid ClaimId);