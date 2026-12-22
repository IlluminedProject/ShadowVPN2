namespace ShadowVPN2.Contracts.Routing;

public sealed record RouterRuleTargetParseResult(
    IReadOnlyList<string> Domains,
    IReadOnlyList<string> DomainSuffixes,
    IReadOnlyList<string> DomainKeywords,
    IReadOnlyList<string> DomainRegexes,
    IReadOnlyList<string> DestinationCidrs,
    IReadOnlyList<string> RuleSetTags,
    IReadOnlyList<RouterRuleSetReference> RuleSetReferences,
    IReadOnlyList<RouterRuleTargetParseError> Errors) {
    public bool HasTargets {
        get => Domains.Count + DomainSuffixes.Count + DomainKeywords.Count + DomainRegexes.Count +
            DestinationCidrs.Count + RuleSetTags.Count > 0;
    }
}