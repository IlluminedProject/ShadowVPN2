using System.Net;
using System.Text.Json;
using FluentValidation;
using Raven.Client.Exceptions;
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
    NodeWarpPoolService warpPoolService,
    ExternalProxyService externalProxyService,
    FrontendUserContext userContext,
    ILogger<RouterApplicationService> logger) : IRouterApplicationService {
    public async Task<RouterSettingsResponse> GetSettingsAsync(CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await routerSettingsService.GetAsync(cancellationToken);
    }

    public async Task SaveSettingsAsync(RouterSettingsRequest request,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try {
            await routerSettingsService.UpdateAsync(request, cancellationToken);
        }
        catch (ValidationException exception) {
            throw new ApplicationServiceException(HttpStatusCode.BadRequest, exception.Message, exception);
        }
        catch (AppException exception) {
            throw TranslateWarpException(exception);
        }
    }

    public async Task<JsonElement> GetRuleSetTagAsync(Guid sourceId, string tag,
        CancellationToken cancellationToken) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        try {
            return await routerSettingsService.GetRuleSetTagAsync(sourceId, tag, cancellationToken);
        }
        catch (AppException exception) {
            throw new ApplicationServiceException((HttpStatusCode)exception.StatusCode, exception.Message, exception);
        }
    }

    public async Task<RouterRuleSetIndexResponse> GetRuleSetIndexAsync(CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        try {
            return await routerSettingsService.GetRuleSetIndexAsync(cancellationToken);
        }
        catch (Exception exception) when (exception is RavenException or IOException or TimeoutException) {
            logger.LogWarning(exception, "Failed to read router rule-set index");
            throw new ApplicationServiceException(HttpStatusCode.ServiceUnavailable,
                "Could not load the rule-set index", exception);
        }
    }

    public async Task<RouterRuleSetRefreshResponse> RefreshRuleSetsAsync(
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try {
            return await routerSettingsService.RefreshRuleSetsAsync(cancellationToken);
        }
        catch (AppException exception) {
            throw TranslateWarpException(exception);
        }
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

    public async Task<IReadOnlyList<ExternalProxySummaryResponse>> GetExternalProxiesAsync(
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await externalProxyService.ListAsync(cancellationToken);
    }

    public async Task<ExternalProxyPreviewResponse> PreviewExternalProxyAsync(ExternalProxyPreviewRequest request,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try { return externalProxyService.Preview(request); }
        catch (ArgumentException exception) {
            throw TranslateExternalProxyException(HttpStatusCode.BadRequest, exception);
        }
    }

    public async Task<ExternalProxySummaryResponse> ImportExternalProxyAsync(ExternalProxyImportRequest request,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try { return await externalProxyService.ImportAsync(request, cancellationToken); }
        catch (ArgumentException exception) {
            throw TranslateExternalProxyException(HttpStatusCode.BadRequest, exception);
        }
    }

    public async Task<ExternalProxySummaryResponse> ReimportExternalProxyAsync(Guid id,
        ExternalProxyImportRequest request, CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try { return await externalProxyService.ReimportAsync(id, request, cancellationToken); }
        catch (ArgumentException exception) {
            throw TranslateExternalProxyException(HttpStatusCode.BadRequest, exception);
        }
        catch (KeyNotFoundException exception) {
            throw TranslateExternalProxyException(HttpStatusCode.NotFound, exception);
        }
    }

    public async Task DeleteExternalProxyAsync(Guid id, CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try { await externalProxyService.DeleteAsync(id, cancellationToken); }
        catch (KeyNotFoundException exception) {
            throw TranslateExternalProxyException(HttpStatusCode.NotFound, exception);
        }
        catch (InvalidOperationException exception) {
            throw TranslateExternalProxyException(HttpStatusCode.Conflict, exception);
        }
    }

    private static ApplicationServiceException TranslateExternalProxyException(HttpStatusCode statusCode,
        Exception exception) {
        return new ApplicationServiceException(statusCode, exception.Message, exception);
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