using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ShadowVPN2.Contracts.Networking;
using ShadowVPN2.Contracts.Subscriptions;

namespace ShadowVPN2.Frontend.Api;

public static class SubscriptionLinkBuilder {
    private static readonly HostName Loopback = HostName.Parse("127.0.0.1");

    public static string CreateWireGuardConfig(WireGuardConnectionInfo connection) {
        var builder = new ConfigBuilder()
            .AddSection("Interface")
            .Add("PrivateKey", connection.PrivateKey)
            .Add("Address", FormatWireGuardAddress(connection.AssignedIp))
            .Add("MTU", connection.Mtu);

        builder
            .AddOptional("Jc", connection.Jc)
            .AddOptional("Jmin", connection.Jmin)
            .AddOptional("Jmax", connection.Jmax)
            .AddOptional("S1", connection.S1)
            .AddOptional("S2", connection.S2)
            .AddOptional("S3", connection.S3)
            .AddOptional("S4", connection.S4)
            .AddOptional("H1", connection.H1)
            .AddOptional("H2", connection.H2)
            .AddOptional("H3", connection.H3)
            .AddOptional("H4", connection.H4)
            .AddOptional("I1", connection.I1)
            .AddOptional("I2", connection.I2)
            .AddOptional("I3", connection.I3)
            .AddOptional("I4", connection.I4)
            .AddOptional("I5", connection.I5);

        return builder
            .AddSection("Peer")
            .Add("PublicKey", connection.ServerPublicKey)
            .Add("Endpoint", connection.ServerAddress.ToAddress(connection.ServerPort).FormatWithPort())
            .Add("AllowedIPs", "0.0.0.0/0, ::/0")
            .Add("PersistentKeepalive", 25)
            .Build();
    }

    public static string CreateWireGuardShareUrl(WireGuardConnectionInfo connection) {
        return WireGuardShareUrlBuilder.Build(connection);
    }

    public static string CreateHysteria2ShareUrl(Hysteria2ConnectionInfo connection, string clientName) {
        return Hysteria2ShareUrlBuilder.Build(connection, clientName);
    }

    public static string CreateNaiveProxyShareUrl(NaiveProxyConnectionInfo connection, string clientName) {
        return NaiveProxyShareUrlBuilder.Build(connection, clientName);
    }


    public static string CreateFreeTurnShareUrl(FreeTurnConnectionInfo transport, string clientName,
        string? wireGuardConfig) {
        var payload = new Dictionary<string, object?> {
            ["v"] = 1,
            ["provider"] = "vk",
            ["peer"] = transport.Peer.FormatWithPort(transport.Peer.Port ?? 443)
        };
        var turnTransport = string.Equals(transport.TurnTransport, "Udp", StringComparison.OrdinalIgnoreCase)
            ? "udp"
            : null;
        if (turnTransport is not null)
            payload["transport"] = turnTransport;
        if (transport.Mode == 1)
            payload["mode"] = "tcp";
        AddPayloadValue(payload, "obf", GetObfuscationName(transport.ObfuscationProfile));
        AddPayloadValue(payload, "key", transport.ObfuscationKey);
        payload["n"] = transport.Streams;
        payload["cid"] = transport.ClientId;
        AddPayloadValue(payload, "name", clientName);
        AddPayloadValue(payload, "wg", wireGuardConfig);
        var json = JsonSerializer.Serialize(payload);
        var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(json))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
        return $"freeturn://{encoded}";
    }

    public static ProtocolConnectionInfo CreateLocalConnection(ProtocolConnectionInfo connection) {
        return connection switch {
            WireGuardConnectionInfo wireGuard => CopyWireGuard(wireGuard, Loopback, 9000,
                Math.Min(wireGuard.Mtu, 1280)),
            Hysteria2ConnectionInfo hysteria2 => new Hysteria2ConnectionInfo {
                ServerAddress = Loopback,
                PortBinding = new PortBinding(9000),
                Password = hysteria2.Password,
                ObfsType = hysteria2.ObfsType,
                ObfsPassword = hysteria2.ObfsPassword,
                Sni = hysteria2.Sni,
                Insecure = hysteria2.Insecure,
                PinSha256 = hysteria2.PinSha256
            },
            NaiveProxyConnectionInfo naiveProxy => new NaiveProxyConnectionInfo {
                ServerAddress = Loopback,
                ServerPort = 9000,
                Quic = naiveProxy.Quic,
                Username = naiveProxy.Username,
                Password = naiveProxy.Password,
                Sni = naiveProxy.Sni,
                Insecure = naiveProxy.Insecure,
                PinSha256 = naiveProxy.PinSha256
            },
            _ => throw new InvalidOperationException("Unsupported connection type")
        };
    }

    private static string FormatWireGuardAddress(string address) {
        if (address.Contains('/', StringComparison.Ordinal))
            return address;

        return IPAddress.TryParse(address, out var ipAddress) && ipAddress.AddressFamily == AddressFamily.InterNetworkV6
            ? $"{address}/128"
            : $"{address}/32";
    }

    private static WireGuardConnectionInfo CopyWireGuard(WireGuardConnectionInfo source, HostName address, int port,
        int mtu) {
        return new WireGuardConnectionInfo {
            ServerAddress = address,
            ServerPort = port,
            PrivateKey = source.PrivateKey,
            AssignedIp = source.AssignedIp,
            ServerPublicKey = source.ServerPublicKey,
            Mtu = mtu,
            IsAmneziaWg = source.IsAmneziaWg,
            Jc = source.Jc,
            Jmin = source.Jmin,
            Jmax = source.Jmax,
            S1 = source.S1,
            S2 = source.S2,
            S3 = source.S3,
            S4 = source.S4,
            H1 = source.H1,
            H2 = source.H2,
            H3 = source.H3,
            H4 = source.H4,
            I1 = source.I1,
            I2 = source.I2,
            I3 = source.I3,
            I4 = source.I4,
            I5 = source.I5
        };
    }


    private static string Optional(string key, string? value) {
        return string.IsNullOrWhiteSpace(value) ? string.Empty : $"{key} = {value}\n";
    }


    private static string? GetObfuscationName(string? profile) {
        return profile switch {
            "RtpOpus" => "rtpopus",
            "RtpOpus2" => "rtpopus2",
            "RtpOpus3" => "rtpopus3",
            _ => null
        };
    }

    private static void AddPayloadValue(IDictionary<string, object?> payload, string key, string? value) {
        if (!string.IsNullOrEmpty(value))
            payload[key] = value;
    }
}