using ShadowVPN2.Entities.Base;

namespace ShadowVPN2.Entities.Routing;

public sealed class EntityWarpAccount : IEntityId {
    public required string Name { get; set; }
    public DateTimeOffset CreatedAt { get; init; }
    public DateTimeOffset UpdatedAt { get; set; }
    public string? AccountId { get; set; }
    public string? AccessToken { get; set; }
    public string? WireGuardPrivateKey { get; set; }
    public string? WireGuardPeerPublicKey { get; set; }
    public string? WireGuardIpv4 { get; set; }
    public string? WireGuardIpv6 { get; set; }
    public byte[]? WireGuardReserved { get; set; }
    public string? MasquePrivateKey { get; set; }
    public string? MasquePeerPublicKey { get; set; }
    public string? MasqueIpv4 { get; set; }
    public string? MasqueIpv6 { get; set; }

    internal bool HasWireGuard {
        get => !string.IsNullOrWhiteSpace(WireGuardPrivateKey) && !string.IsNullOrWhiteSpace(WireGuardPeerPublicKey);
    }

    internal bool HasMasque {
        get => !string.IsNullOrWhiteSpace(MasquePrivateKey) && !string.IsNullOrWhiteSpace(MasquePeerPublicKey);
    }

    public required string Id { get; init; }
}