namespace ShadowVPN2.Contracts.Routing;

public sealed record WarpFindJunkRequest(
    Guid NodeId,
    Guid? AccountId = null,
    Guid? RegistrationNodeId = null,
    int? TunnelJobs = null,
    string? Interface = null,
    string? I1 = null);