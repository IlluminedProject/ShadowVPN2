using System.Text.Json;
using ShadowVPN2.Contracts.Nodes;
using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Contracts.Application;

public interface IRouterApplicationService {
    Task<RouterSettingsResponse> GetSettingsAsync(CancellationToken cancellationToken = default,
        bool includeSecrets = false);

    Task SaveSettingsAsync(RouterSettingsRequest request, CancellationToken cancellationToken = default);
    Task<RouterRuleSetIndexResponse> GetRuleSetIndexAsync(CancellationToken cancellationToken = default);
    Task<JsonElement> GetRuleSetTagAsync(Guid sourceId, string tag, CancellationToken cancellationToken);

    Task<RouterRuleSetRefreshResponse> RefreshRuleSetsAsync(RouterRuleSetRefreshRequest request,
        CancellationToken cancellationToken = default);

    Task<IAsyncDisposable> SubscribeRuleSetIndexAsync(Func<RouterRuleSetIndexResponse, Task> onUpdate,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<NodeResponse>> GetNodesAsync(CancellationToken cancellationToken = default);
    Task<RouterNodeStatus?> GetRuntimeStatusAsync(Guid nodeId, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<NodeWarpNodeResponse>> GetWarpNodesAsync(CancellationToken cancellationToken = default);

    Task UpdateNodeWarpSettingsAsync(Guid nodeId, NodeWarpSettings settings,
        CancellationToken cancellationToken = default);

    Task RescanNodeWarpAsync(Guid nodeId, CancellationToken cancellationToken = default);

    Task<WarpAccountSummaryResponse> ImportNodeWarpAccountAsync(Guid nodeId, WarpAccountImportRequest request,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<ExternalProxyCandidateResponse>> ParseExternalProxiesAsync(ExternalProxyParseRequest request,
        CancellationToken cancellationToken = default);

    Task<ExternalProxySecretResponse> GetExternalProxySecretAsync(Guid exitId,
        CancellationToken cancellationToken = default);
}