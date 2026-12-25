using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace ShadowVPN2.Data.SingBox;

public sealed class SingBoxRuntimeEndpoint {
    public SingBoxRuntimeEndpoint() {
        using var apiListener = new TcpListener(IPAddress.Loopback, 0);
        apiListener.Start();
        var apiPort = ((IPEndPoint)apiListener.LocalEndpoint).Port;
        Address = $"127.0.0.1:{apiPort}";
    }

    public string Address { get; }
    public string Secret { get; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
}