using System.Text.Json.Serialization;

namespace ShadowVPN2.Contracts.Routing;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record WarpScanRequest(
    Guid NodeId,
    WarpScanProtocol Protocol,
    Guid? AccountId = null,
    Guid? RegistrationNodeId = null,
    int? TunnelJobs = null,
    string? Interface = null,
    WarpAmneziaWgOptions? AmneziaWg = null,
    string? ServerName = null);