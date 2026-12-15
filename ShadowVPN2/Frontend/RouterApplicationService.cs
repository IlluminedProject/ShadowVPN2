using System.Net;
using FluentValidation;
using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Exceptions;
using ShadowVPN2.Infrastructure.Authentication;

namespace ShadowVPN2.Frontend;

public sealed class RouterApplicationService(
    RouterSettingsService routerSettingsService,
    NodeService nodeService,
    RouterRuntimeService routerRuntimeService,
    RouterRuleSetSynchronizer ruleSetSynchronizer,
    NodeWarpPoolService warpPoolService,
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

    public async Task<IReadOnlyList<NodeWarpNodeResponse>> GetWarpNodesAsync(
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await warpPoolService.GetNodeStatesAsync(cancellationToken);
    }

    public async Task UpdateNodeWarpSettingsAsync(Guid nodeId, NodeWarpSettings settings,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try {
            await warpPoolService.UpdateNodeSettingsAsync(nodeId, settings, cancellationToken);
        }
        catch (ValidationException exception) {
            throw TranslateValidationException(exception);
        }
        catch (AppException exception) {
            throw TranslateWarpException(exception);
        }
    }

    public async Task RescanNodeWarpAsync(Guid nodeId, CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try {
            await warpPoolService.RescanAsync(nodeId, cancellationToken);
        }
        catch (AppException exception) {
            throw TranslateWarpException(exception);
        }
    }

    public async Task<WarpAccountSummaryResponse> ImportNodeWarpAccountAsync(Guid nodeId,
        WarpAccountImportRequest request, CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try {
            return await warpPoolService.ImportAccountAsync(nodeId, request.Name, request.AccountJson,
                cancellationToken);
        }
        catch (AppException exception) {
            throw TranslateWarpException(exception);
        }
    }

    internal static ApplicationServiceException TranslateValidationException(ValidationException exception) {
        return new ApplicationServiceException(HttpStatusCode.BadRequest, "The WARP node settings are invalid.",
            exception);
    }

    internal static ApplicationServiceException TranslateWarpException(AppException exception) {
        var statusCode = (HttpStatusCode)exception.StatusCode;
        var message = exception.StatusCode >= StatusCodes.Status500InternalServerError
            ? "An internal server error occurred."
            : exception.Message;
        return new ApplicationServiceException(statusCode, message, exception);
    }
}