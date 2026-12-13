using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Infrastructure.Authentication;

namespace ShadowVPN2.Frontend;

public sealed class RouterApplicationService(
    RouterSettingsService routerSettingsService,
    NodeService nodeService,
    RouterRuntimeService routerRuntimeService,
    RouterRuleSetSynchronizer ruleSetSynchronizer,
    FrontendUserContext userContext) : IRouterApplicationService {
    public async Task<RouterSettingsResponse> GetSettingsAsync(CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await routerSettingsService.GetAsync(cancellationToken);
    }

    public async Task SaveSettingsAsync(RouterSettingsRequest request,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        await routerSettingsService.UpdateAsync(request, cancellationToken);
    }

    public async Task<RouterCatalogResponse> GetCatalogAsync(CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await ruleSetSynchronizer.GetCatalogAsync(RouterSingBoxExtension.RuleSetDirectory,
            cancellationToken: cancellationToken);
    }

    public async Task<RouterRuleSetRefreshResponse> RefreshRuleSetsAsync(
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        var settings = await routerSettingsService.GetAsync(cancellationToken);
        var requiredRuleSets = settings.Enabled
            ? settings.Rules.Where(rule => rule.Enabled)
                .SelectMany(rule => rule.GeoIpRuleSetIds.Concat(rule.GeoSiteRuleSetIds).Concat(rule.CustomRuleSetIds))
                .Distinct()
            : [];
        return await ruleSetSynchronizer.SynchronizeAsync(settings.RuleSets, RouterSingBoxExtension.RuleSetDirectory,
            requiredRuleSets, true, cancellationToken);
    }

    public async Task<IReadOnlyList<NodeResponse>> GetNodesAsync(CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await nodeService.GetNodeResponsesAsync(cancellationToken);
    }

    public async Task<RouterNodeStatus?> GetRuntimeStatusAsync(Guid nodeId,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await routerRuntimeService.GetStatusAsync(nodeId, cancellationToken);
    }
}