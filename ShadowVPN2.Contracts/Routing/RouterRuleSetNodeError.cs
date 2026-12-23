namespace ShadowVPN2.Contracts.Routing;

public sealed record RouterRuleSetNodeError(
    Guid NodeId,
    string NodeName,
    string Error,
    string ErrorDetails,
    DateTimeOffset FailedAt);