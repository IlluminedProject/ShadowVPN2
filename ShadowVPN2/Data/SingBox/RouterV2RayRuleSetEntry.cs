namespace ShadowVPN2.Data.SingBox;

internal sealed record RouterV2RayRuleSetEntry(
    RouterV2RayMatchKind Kind,
    string Value,
    IReadOnlyList<string> Attributes);

internal enum RouterV2RayMatchKind {
    DomainKeyword,
    DomainRegex,
    DomainSuffix,
    Domain,
    IpCidr
}