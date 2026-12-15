using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Infrastructure.Authentication;

namespace ShadowVPN2.Controllers;

[ApiController]
[Route("api/router/warp")]
[Authorize(Policy = AppPermissions.Settings.View)]
public sealed class WarpController(WarpScoutService service) : ControllerBase {
    [HttpPost("accounts/import")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task<WarpAccountSummaryResponse> ImportAccount([FromBody] WarpAccountImportRequest request,
        CancellationToken ct) {
        return service.ImportAccountAsync(request.Name, request.AccountJson, ct);
    }

    [HttpPost("accounts/register")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task<WarpAccountSummaryResponse> RegisterAccount([FromBody] WarpAccountRegistrationRequest request,
        CancellationToken ct) {
        return service.EnsureOrRegisterAccountAsync(request.NodeId, request.IncludeMasque, ct);
    }

    [HttpPost("scans")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task<WarpScanStatus> StartScan([FromBody] WarpScanRequest request, CancellationToken ct) {
        return service.StartAsync(request, ct);
    }

    [HttpPost("find-junk")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task<WarpScanStatus> FindJunk([FromBody] WarpFindJunkRequest request, CancellationToken ct) {
        return service.FindJunkAsync(request, ct);
    }

    [HttpPost("find-sni")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task<WarpScanStatus> FindSni([FromBody] WarpFindSniRequest request, CancellationToken ct) {
        return service.FindSniAsync(request, ct);
    }

    [HttpGet("scans/{scanId:guid}")]
    public Task<WarpScanStatus> Get(Guid scanId, CancellationToken ct) {
        return service.GetAsync(scanId, ct);
    }

    [HttpDelete("scans/{scanId:guid}")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public Task<WarpScanStatus> Cancel(Guid scanId, CancellationToken ct) {
        return service.CancelAsync(scanId, ct);
    }
}