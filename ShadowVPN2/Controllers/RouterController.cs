using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Infrastructure.Authentication;

namespace ShadowVPN2.Controllers;

[ApiController]
[Route("api/router")]
[Authorize(Policy = AppPermissions.Settings.View)]
public sealed class RouterController(
    RouterSettingsService routerSettingsService,
    NodeWarpPoolService warpPoolService,
    ExternalProxyService externalProxyService) : ControllerBase {
    [HttpGet]
    public Task<RouterSettingsResponse> Get(CancellationToken cancellationToken) =>
        routerSettingsService.GetAsync(cancellationToken);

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

    [HttpGet("external-proxies")]
    public Task<IReadOnlyList<ExternalProxySummaryResponse>> GetExternalProxies(CancellationToken ct) {
        return externalProxyService.ListAsync(ct);
    }

    [HttpPost("external-proxies/preview")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public ExternalProxyPreviewResponse PreviewExternalProxy([FromBody] ExternalProxyPreviewRequest request) {
        return externalProxyService.Preview(request);
    }

    [HttpPost("external-proxies/import")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task<ExternalProxySummaryResponse> ImportExternalProxy([FromBody] ExternalProxyImportRequest request,
        CancellationToken ct) {
        return externalProxyService.ImportAsync(request, ct);
    }

    [HttpPut("external-proxies/{id:guid}/reimport")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task<ExternalProxySummaryResponse> ReimportExternalProxy(Guid id,
        [FromBody] ExternalProxyImportRequest request, CancellationToken ct) {
        return externalProxyService.ReimportAsync(id, request, ct);
    }

    [HttpDelete("external-proxies/{id:guid}")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task DeleteExternalProxy(Guid id, CancellationToken ct) {
        return externalProxyService.DeleteAsync(id, ct);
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