using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Exceptions;
using ShadowVPN2.Infrastructure.Authentication;

namespace ShadowVPN2.Controllers;

[ApiController]
[Route("api/router")]
[Authorize(Policy = AppPermissions.Settings.View)]
public sealed class RouterController(
    RouterSettingsService routerSettingsService,
    NodeWarpPoolService warpPoolService,
    IAuthorizationService authorization) : ControllerBase {
    [HttpGet]
    [ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
    public async Task<RouterSettingsResponse> Get(CancellationToken cancellationToken,
        [FromQuery] bool includeSecrets = false) {
        if (includeSecrets &&
            !(await authorization.AuthorizeAsync(User, AppPermissions.Settings.ViewSecrets)).Succeeded) {
            throw new AppException(StatusCodes.Status403Forbidden,
                "Viewing proxy secrets requires Settings.ViewSecrets.");
        }

        return await routerSettingsService.GetAsync(cancellationToken, includeSecrets);
    }

    [HttpPut]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task Put([FromBody] RouterSettingsRequest request, CancellationToken cancellationToken) =>
        routerSettingsService.UpdateAsync(request, cancellationToken);

    [HttpGet("warp/nodes")]
    public Task<IReadOnlyList<NodeWarpNodeResponse>> GetWarpNodes(CancellationToken ct) {
        return warpPoolService.GetNodeStatesAsync(ct);
    }

    [HttpPut("warp/nodes/{nodeId:guid}/settings")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task PutWarpSettings(Guid nodeId, [FromBody] NodeWarpSettings settings, CancellationToken ct) {
        return warpPoolService.UpdateNodeSettingsAsync(nodeId, settings, ct);
    }

    [HttpPost("warp/nodes/{nodeId:guid}/rescan")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task RescanWarpNode(Guid nodeId, CancellationToken ct) {
        return warpPoolService.RescanAsync(nodeId, ct);
    }

    [HttpPost("warp/nodes/{nodeId:guid}/accounts/import")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task<WarpAccountSummaryResponse> ImportWarpAccount(Guid nodeId,
        [FromBody] WarpAccountImportRequest request, CancellationToken ct) {
        return warpPoolService.ImportAccountAsync(nodeId, request.Name, request.AccountJson, ct);
    }

    [HttpPost("external-proxies/parse")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    [ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
    public IReadOnlyList<ExternalProxyCandidateResponse> ParseExternalProxies(
        [FromBody] ExternalProxyParseRequest request) {
        return ExternalProxyParser.ParseCandidates(request.Input);
    }

    [HttpGet("exits/{exitId:guid}/secret")]
    [Authorize(Policy = AppPermissions.Settings.ViewSecrets)]
    [ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
    public Task<ExternalProxySecretResponse> GetExternalProxySecret(Guid exitId, CancellationToken ct) {
        return routerSettingsService.GetExternalProxySecretAsync(exitId, ct);
    }

    [HttpGet("rulesets/{sourceId:guid}/tag")]
    public Task<JsonElement> GetRuleSetTag(Guid sourceId, [FromQuery] string tag, CancellationToken ct) {
        return routerSettingsService.GetRuleSetTagAsync(sourceId, tag, ct);
    }

    [HttpGet("rulesets/index")]
    public Task<RouterRuleSetIndexResponse> GetRuleSetIndex(CancellationToken cancellationToken) {
        return routerSettingsService.GetRuleSetIndexAsync(cancellationToken);
    }

    [HttpPost("rule-sets/refresh")]
    [HttpPost("rulesets/refresh")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task<RouterRuleSetRefreshResponse> RefreshRuleSets(
        [FromBody(EmptyBodyBehavior = EmptyBodyBehavior.Allow)]
        RouterRuleSetRefreshRequest? request, CancellationToken cancellationToken) {
        return routerSettingsService.RefreshRuleSetsAsync(request ?? new RouterRuleSetRefreshRequest(),
            cancellationToken);
    }
}