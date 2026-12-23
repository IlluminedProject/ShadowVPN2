namespace ShadowVPN2.Entities.Routing;

public sealed record RouterRuleSetAttempt(string Fingerprint, long Generation, int FailedRounds = 0);