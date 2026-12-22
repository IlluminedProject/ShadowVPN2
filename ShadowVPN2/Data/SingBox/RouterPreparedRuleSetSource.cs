using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Data.SingBox;

public sealed record RouterPreparedRuleSetSource(
    IReadOnlyList<RouterRuleSetTag> Tags,
    Func<string, CancellationToken, Task<RouterRuntimeRuleSet>> CompileAsync);