using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.WarpScout;

internal sealed record WarpScanEvent(
    string? Phase = null,
    int Done = 0,
    int Total = 0,
    WarpScanEndpoint? Endpoint = null,
    IReadOnlyList<WarpScanEndpoint>? FinalEndpoints = null,
    WarpAmneziaWgOptions? BestAmneziaWg = null,
    string? BestServerName = null,
    string? Error = null);