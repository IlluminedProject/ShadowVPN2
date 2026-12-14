namespace ShadowVPN2.Contracts.Routing;

public sealed record WarpScanStatus(
    Guid ScanId,
    Guid NodeId,
    Guid? AccountId,
    WarpScanState State,
    string Phase,
    int Done,
    int Total,
    IReadOnlyList<WarpScanEndpoint> Endpoints,
    WarpAmneziaWgOptions? BestAmneziaWg,
    string? BestServerName,
    string? Error);