namespace ShadowVPN2.Contracts.Routing;

public sealed record WarpScanEndpoint(
    string Ip,
    int Port,
    string? Country,
    string? Colocation,
    double? LossPercent,
    double? RttMilliseconds,
    bool TornDown);