using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Infrastructure.Configurations;

namespace ShadowVPN2.Controllers;

[ApiController]
[Route("api/router/warp/internal")]
[AllowAnonymous]
public sealed class WarpInternalController(
    WarpScoutService service,
    NodeWarpPoolService poolService,
    WarpScoutMeshClient meshClient,
    IOptions<LocalConfiguration> localConfiguration) : ControllerBase {
    [HttpPost("accounts/register")]
    public async Task<WarpAccountSummaryResponse> Register([FromBody] WarpAccountRegistrationRequest request,
        CancellationToken ct) {
        await RequirePeerAsync(ct);
        return await service.RegisterLocalAsync(request.IncludeMasque, ct);
    }

    [HttpPost("accounts/import")]
    public async Task<WarpAccountSummaryResponse> ImportAccount([FromBody] WarpAccountImportRequest request,
        CancellationToken ct) {
        await RequirePeerAsync(ct);
        return await poolService.ImportAccountAsync(localConfiguration.Value.NodeId, request.Name,
            request.AccountJson, ct);
    }

    [HttpPost("pool/rescan")]
    public async Task<bool> RescanPool(CancellationToken ct) {
        await RequirePeerAsync(ct);
        return await poolService.TriggerRemoteRescanAsync(ct);
    }

    [HttpPost("scans")]
    public async Task<WarpScanStatus> Start([FromBody] WarpScanRequest request, CancellationToken ct) {
        await RequirePeerAsync(ct);
        return await service.StartLocalAsync(request, ct);
    }

    [HttpPost("find-junk")]
    public async Task<WarpScanStatus> FindJunk([FromBody] WarpFindJunkRequest request, CancellationToken ct) {
        await RequirePeerAsync(ct);
        return await service.FindJunkLocalAsync(request, ct);
    }

    [HttpPost("find-sni")]
    public async Task<WarpScanStatus> FindSni([FromBody] WarpFindSniRequest request, CancellationToken ct) {
        await RequirePeerAsync(ct);
        return await service.FindSniLocalAsync(request, ct);
    }

    [HttpGet("scans/{scanId:guid}")]
    public async Task<WarpScanStatus> Get(Guid scanId, CancellationToken ct) {
        await RequirePeerAsync(ct);
        return await service.GetLocalAsync(scanId, ct);
    }

    [HttpDelete("scans/{scanId:guid}")]
    public async Task<WarpScanStatus> Cancel(Guid scanId, CancellationToken ct) {
        await RequirePeerAsync(ct);
        return await service.CancelLocalAsync(scanId, ct);
    }

    private async Task RequirePeerAsync(CancellationToken ct) {
        var localAddress = HttpContext.Features.Get<IHttpConnectionFeature>()?.LocalIpAddress;
        var expected = IPAddress.Parse($"100.64.0.{localConfiguration.Value.NodeNumber + 10}");
        if (localAddress?.MapToIPv4().Equals(expected) != true)
            throw new UnauthorizedAccessException("WARP mesh access is required.");
        var certificate = await HttpContext.Features.GetRequiredFeature<ITlsConnectionFeature>()
            .GetClientCertificateAsync(ct);
        if (certificate is null || !await meshClient.IsTrustedPeerAsync(certificate, ct))
            throw new UnauthorizedAccessException("A trusted cluster node certificate is required.");
    }
}