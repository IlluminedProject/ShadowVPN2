namespace ShadowVPN2.Contracts.Routing;

public sealed record RouterRuleTargetParseError(int LineNumber, string RawLine, string Message);