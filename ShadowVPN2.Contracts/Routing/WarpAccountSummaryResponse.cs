namespace ShadowVPN2.Contracts.Routing;

public sealed class WarpAccountSummaryResponse {
    public required Guid Id { get; init; }
    public required string Name { get; init; }
    public DateTimeOffset CreatedAt { get; init; }
    public DateTimeOffset UpdatedAt { get; init; }
    public string? WireGuardIpv4 { get; init; }
    public string? WireGuardIpv6 { get; init; }
    public string? MasqueIpv4 { get; init; }
    public string? MasqueIpv6 { get; init; }
    public bool HasWireGuard { get; init; }
    public bool HasMasque { get; init; }
}