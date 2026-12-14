namespace ShadowVPN2.WarpScout;

internal sealed class WarpScoutCredentials {
    internal string? WireGuardPrivateKey { get; init; }
    internal string? WireGuardPeerPublicKey { get; init; }
    internal string? WireGuardIpv4 { get; init; }
    internal string? WireGuardIpv6 { get; init; }
    internal string? MasquePrivateKey { get; init; }
    internal string? MasquePeerPublicKey { get; init; }
    internal string? MasqueIpv4 { get; init; }
    internal string? MasqueIpv6 { get; init; }

    internal bool HasWireGuard {
        get => !string.IsNullOrWhiteSpace(WireGuardPrivateKey) &&
               !string.IsNullOrWhiteSpace(WireGuardPeerPublicKey);
    }

    internal bool HasMasque {
        get => !string.IsNullOrWhiteSpace(MasquePrivateKey) &&
               !string.IsNullOrWhiteSpace(MasquePeerPublicKey);
    }
}