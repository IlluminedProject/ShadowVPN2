using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace ShadowVPN2.Data.SingBox;

public sealed class SingBoxRuntimeEndpoint {
    public SingBoxRuntimeEndpoint() {
        using var apiListener = new TcpListener(IPAddress.Loopback, 0);
        using var probeListener = new TcpListener(IPAddress.Loopback, 0);
        apiListener.Start();
        probeListener.Start();
        var apiPort = ((IPEndPoint)apiListener.LocalEndpoint).Port;
        var probePort = ((IPEndPoint)probeListener.LocalEndpoint).Port;
        Address = $"127.0.0.1:{apiPort}";
        ProbePort = probePort;
    }

    public string Address { get; }
    public int ProbePort { get; }
    public string Secret { get; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
}