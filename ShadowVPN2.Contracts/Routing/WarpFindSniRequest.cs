namespace ShadowVPN2.Contracts.Routing;

public sealed record WarpFindSniRequest(
    Guid NodeId,
    WarpScanProtocol Protocol,
    Guid? AccountId = null,
    Guid? RegistrationNodeId = null,
    int? TunnelJobs = null,
    string? Interface = null);