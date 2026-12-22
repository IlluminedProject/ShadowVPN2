namespace ShadowVPN2.Data.SingBox;

internal sealed record RouterV2RayRuleSetCategory(IReadOnlyList<RouterV2RayRuleSetEntry> Entries, bool Invert);