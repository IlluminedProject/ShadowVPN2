using System.Collections.ObjectModel;

namespace ShadowVPN2.Contracts.Routing;

public static class RouterTrafficProtocols {
    // Protocol identifiers from the sing-box-lx revision pinned in ShadowVPN2/Dockerfile.
    public static IReadOnlyDictionary<string, string> Labels { get; } = new ReadOnlyDictionary<string, string>(
        new Dictionary<string, string>(StringComparer.Ordinal) {
            ["http"] = "HTTP",
            ["tls"] = "TLS",
            ["quic"] = "QUIC",
            ["bittorrent"] = "BitTorrent",
            ["dns"] = "DNS",
            ["stun"] = "STUN",
            ["dtls"] = "DTLS",
            ["ssh"] = "SSH",
            ["rdp"] = "RDP",
            ["ntp"] = "NTP",
            ["wireguard"] = "WireGuard",
            ["openvpn"] = "OpenVPN",
            ["ike"] = "IKE (IPsec)",
            ["tailscale"] = "Tailscale Disco",
            ["sip"] = "SIP"
        });
}