using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Infrastructure.Authentication;

namespace ShadowVPN2.Controllers;

[ApiController]
[Route("api/router/runtime")]
[Authorize(Policy = AppPermissions.Settings.View)]
public sealed class RouterRuntimeController(RouterRuntimeService runtimeService) : ControllerBase {
    [HttpGet]
    public Task<RouterNodeStatus?> Get([FromQuery] Guid nodeId, CancellationToken cancellationToken) {
        return runtimeService.GetStatusAsync(nodeId == Guid.Empty ? runtimeService.State.NodeId : nodeId,
            cancellationToken);
    }
}