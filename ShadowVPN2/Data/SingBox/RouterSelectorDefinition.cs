using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Data.SingBox;

public sealed record RouterSelectorDefinition(
    Guid? RuleId,
    string Tag,
    IReadOnlyList<string> CandidateTags,
    IReadOnlyList<Guid> CandidateExitIds,
    IReadOnlyList<string> FallbackTags,
    RouterFailureAction FailureAction,
    RouterGroup? Group,
    RouterGroup? FallbackGroup,
    IReadOnlyDictionary<string, string> ExitGroups,
    IReadOnlyDictionary<string, IReadOnlyList<Guid>> ExitIdsByOutboundTag);