using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Infrastructure.Authentication;

namespace ShadowVPN2.Controllers;

[ApiController]
[Route("api/router")]
[Authorize(Policy = AppPermissions.Settings.View)]
public sealed class RouterController(RouterSettingsService routerSettingsService) : ControllerBase {
    [HttpGet]
    public Task<RouterSettingsResponse> Get(CancellationToken cancellationToken) =>
        routerSettingsService.GetAsync(cancellationToken);

    [HttpPut]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task Put([FromBody] RouterSettingsRequest request, CancellationToken cancellationToken) =>
        routerSettingsService.UpdateAsync(request, cancellationToken);
}