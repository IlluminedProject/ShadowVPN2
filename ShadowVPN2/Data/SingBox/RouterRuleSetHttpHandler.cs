using System.Net;
using System.Net.Sockets;

namespace ShadowVPN2.Data.SingBox;

internal static class RouterRuleSetHttpHandler {
    public static SocketsHttpHandler Create() {
        return new SocketsHttpHandler {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectCallback = ConnectAsync
        };
    }

    internal static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context,
        CancellationToken cancellationToken) {
        var endpoint = context.DnsEndPoint;
        var addresses = IPAddress.TryParse(endpoint.Host, out var literal)
            ? [literal]
            : await Dns.GetHostAddressesAsync(endpoint.Host, cancellationToken);
        if (addresses.Length == 0 || addresses.Any(address => !IsPublicAddress(address)))
            throw new HttpRequestException($"Rule-set URL host resolves to a non-public address: {endpoint.Host}");

        Exception? lastException = null;
        foreach (var address in addresses) {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try {
                await socket.ConnectAsync(new IPEndPoint(address, endpoint.Port), cancellationToken);
                return new NetworkStream(socket, true);
            }
            catch (SocketException exception) {
                lastException = exception;
                socket.Dispose();
            }
            catch {
                socket.Dispose();
                throw;
            }
        }

        throw new HttpRequestException($"Could not connect to rule-set host {endpoint.Host}", lastException);
    }

    internal static bool IsPublicAddress(IPAddress address) {
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();

        var bytes = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork) {
            var first = bytes[0];
            var second = bytes[1];
            return first >= 1 && first <= 223 &&
                   !(first == 10) && !(first == 100 && second is >= 64 and <= 127) &&
                   !(first == 127) && !(first == 169 && second == 254) &&
                   !(first == 172 && second is >= 16 and <= 31) &&
                   !(first == 192 && (second == 0 || second == 168)) &&
                   !(first == 192 && second == 88 && bytes[2] == 99) &&
                   !(first == 198 && second is 18 or 19) &&
                   !(first == 198 && second == 51 && bytes[2] == 100) &&
                   !(first == 203 && second == 0 && bytes[2] == 113);
        }

        if (address.AddressFamily != AddressFamily.InterNetworkV6)
            return false;

        // Global unicast space only; reject unique-local, link-local, mapped, and special-use ranges.
        return (bytes[0] & 0xE0) == 0x20 &&
               !(bytes[0] == 0x20 && bytes[1] == 0x01 &&
                 ((bytes[2] == 0x00 && bytes[3] <= 0x01) || (bytes[2] == 0x0D && bytes[3] == 0xB8))) &&
               !(bytes[0] == 0x20 && bytes[1] == 0x02);
    }
}