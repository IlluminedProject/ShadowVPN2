namespace ShadowVPN2.Contracts.Routing;

public sealed record NodeWarpPoolSlot(
    Guid AccountId,
    WarpScanProtocol Protocol,
    string EndpointAddress,
    int EndpointPort,
    string? Colocation,
    string? Country,
    double? LossPercent,
    double? RttMilliseconds,
    WarpAmneziaWgOptions? AmneziaWg,
    string? ServerName);