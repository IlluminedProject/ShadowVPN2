using ShadowVPN2.Contracts.Nodes;
using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Contracts.Application;

public interface IRouterApplicationService {
    Task<RouterSettingsResponse> GetSettingsAsync(CancellationToken cancellationToken = default);
    Task SaveSettingsAsync(RouterSettingsRequest request, CancellationToken cancellationToken = default);
    Task<RouterCatalogResponse> GetCatalogAsync(CancellationToken cancellationToken = default);
    Task<RouterRuleSetRefreshResponse> RefreshRuleSetsAsync(CancellationToken cancellationToken = default);
    Task<IReadOnlyList<NodeResponse>> GetNodesAsync(CancellationToken cancellationToken = default);
    Task<RouterNodeStatus?> GetRuntimeStatusAsync(Guid nodeId, CancellationToken cancellationToken = default);
}