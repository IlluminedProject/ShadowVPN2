using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Infrastructure.Authentication;

namespace ShadowVPN2.Controllers;

[ApiController]
[Route("api/router")]
[Authorize(Policy = AppPermissions.Settings.View)]
public sealed class RouterController(
    RouterSettingsService routerSettingsService,
    RouterRuleSetSynchronizer ruleSetSynchronizer,
    SingBoxService singBoxService) : ControllerBase {
    [HttpGet]
    public Task<RouterSettingsResponse> Get(CancellationToken cancellationToken) =>
        routerSettingsService.GetAsync(cancellationToken);

    [HttpPut]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task Put([FromBody] RouterSettingsRequest request, CancellationToken cancellationToken) =>
        routerSettingsService.UpdateAsync(request, cancellationToken);

    [HttpGet("catalog")]
    public Task<RouterCatalogResponse> GetCatalog(CancellationToken cancellationToken) {
        return ruleSetSynchronizer.GetCatalogAsync(RouterSingBoxExtension.RuleSetDirectory,
            cancellationToken: cancellationToken);
    }

    [HttpPost("rule-sets/refresh")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public async Task<RouterRuleSetRefreshResponse> RefreshRuleSets(CancellationToken cancellationToken) {
        var settings = await routerSettingsService.GetAsync(cancellationToken);
        var requiredRuleSets = settings.Enabled
            ? settings.Rules.Where(rule => rule.Enabled)
                .SelectMany(rule => rule.GeoIpRuleSetIds.Concat(rule.GeoSiteRuleSetIds).Concat(rule.CustomRuleSetIds))
                .Distinct()
            : [];
        var result = await ruleSetSynchronizer.SynchronizeAsync(settings.RuleSets,
            RouterSingBoxExtension.RuleSetDirectory,
            requiredRuleSets, true, cancellationToken);
        await singBoxService.RegenerateAndApplyConfigAsync(cancellationToken);
        return result;
    }
}