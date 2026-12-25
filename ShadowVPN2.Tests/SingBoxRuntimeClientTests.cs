using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Data.SingBox.Models;
using Xunit;

namespace ShadowVPN2.Tests;

// lx: runtime-management — end-to-end check of the REST seam against a local
// stub that mimics the sing-box runtime routes (SPEC 019/152).
public class SingBoxRuntimeClientTests : IDisposable {
    private readonly HttpListener _listener;
    private readonly string _secret = "test-secret";

    private readonly List<(string Method, string Path, string ContentType, string Body)> requests = [];
    private int responseStatus = 204;

    public SingBoxRuntimeClientTests() {
        var port = 51987 + Random.Shared.Next(100);
        while (true) {
            var listener = new HttpListener();
            listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            try {
                listener.Start();
                _listener = listener;
                break;
            }
            catch (HttpListenerException) {
                listener.Close();
                port++;
            }
        }

        Port = port;
        _ = Task.Run(AcceptLoopAsync);
    }

    private int Port { get; }

    public void Dispose() {
        _listener.Stop();
        _listener.Close();
    }

    private async Task AcceptLoopAsync() {
        while (_listener.IsListening) {
            try {
                var context = await _listener.GetContextAsync();
                await HandleAsync(context);
            }
            catch (Exception) when (!_listener.IsListening) {
                return;
            }
        }
    }

    private async Task HandleAsync(HttpListenerContext context) {
        try {
            var auth = context.Request.Headers["Authorization"];
            if (auth != $"Bearer {_secret}") {
                context.Response.StatusCode = 401;
            }
            else {
                using var reader = new StreamReader(context.Request.InputStream);
                var body = await reader.ReadToEndAsync();
                requests.Add((context.Request.HttpMethod, context.Request.Url!.AbsolutePath,
                    context.Request.ContentType ?? string.Empty, body));
                if (context.Request.Url.AbsolutePath.EndsWith("/users", StringComparison.Ordinal) ||
                    (context.Request.Url.AbsolutePath == "/runtime/outbounds/failover" &&
                     context.Request.HttpMethod == "GET")) {
                    var responseBody = context.Request.Url.AbsolutePath == "/runtime/outbounds/failover"
                        ? "{\"failovers\":[]}"
                        : body;
                    await context.Response.OutputStream.WriteAsync(Encoding.UTF8.GetBytes(responseBody));
                }
                else
                    context.Response.StatusCode = responseStatus;
            }
        }
        finally {
            context.Response.Close();
        }
    }

    [Fact]
    public async Task ReplaceInboundUsers_SendsAuthAndPayload() {
        using var client = new SingBoxRuntimeClient($"http://127.0.0.1:{Port}", _secret,
            NullLogger<SingBoxRuntimeClient>.Instance);
        var result = await client.ReplaceInboundUsersAsync("hy2-4443",
            [new RuntimeUserDto { Username = "alice", Password = "secret" }]);

        var user = Assert.Single(result);
        Assert.Equal("alice", user.Username);
    }

    [Fact]
    public async Task RuntimeRoutingMethods_SendExpectedPayloadsAndEscapedTags() {
        using var client = new SingBoxRuntimeClient($"http://127.0.0.1:{Port}", _secret,
            NullLogger<SingBoxRuntimeClient>.Instance);
        var runtimeTag = RouterRuleSetRuntimeTag.FromCanonical("geosite:apple@CN");
        await client.PutRuleSetAsync(runtimeTag, RouterRuleSetFormat.Binary,
            new byte[] { 1, 2, 3 });
        await client.PutRuleSetAsync("source", RouterRuleSetFormat.Source,
            "{}"u8.ToArray());
        await client.DeleteRuleSetAsync(runtimeTag);
        await client.PutFailoversAsync([
            new FailoverOutboundConfig {
                Tag = "router-default", Tiers = [new FailoverTierConfig { Outbounds = ["exit"] }]
            }
        ]);
        await client.DeleteFailoverAsync("router-default");
        await client.PutRouteAsync(
            [new SingBoxRouteRule { Action = "route", RuleSet = [runtimeTag], Outbound = "router-local" }],
            "router-block");

        Assert.Contains(requests, request => request.Method == "PUT" &&
                                             request.Path == $"/runtime/rule-sets/{runtimeTag}" &&
                                             request.ContentType.StartsWith("application/octet-stream",
                                                 StringComparison.Ordinal));
        Assert.Contains(requests, request => request.Method == "PUT" && request.Path == "/runtime/rule-sets/source" &&
                                             request.ContentType.StartsWith("application/json",
                                                 StringComparison.Ordinal));
        Assert.Contains(requests,
            request => request.Method == "DELETE" && request.Path == $"/runtime/rule-sets/{runtimeTag}");
        var failovers = Assert.Single(requests, request => request.Path == "/runtime/outbounds/failover" &&
                                                           request.Method == "PUT").Body;
        Assert.Contains("\"failovers\"", failovers);
        Assert.Contains(requests, request => request.Method == "DELETE" &&
                                             request.Path == "/runtime/outbounds/failover/router-default");
        var route = Assert.Single(requests, request => request.Path == "/runtime/route").Body;
        Assert.Contains($"\"rule_set\":[\"{runtimeTag}\"]", route);
        Assert.Contains("\"final\":\"router-block\"", route);
    }

    [Fact]
    public async Task RuntimeExitMethods_SendTypedPayloadsAndEscapedTags() {
        using var client = new SingBoxRuntimeClient($"http://127.0.0.1:{Port}", _secret,
            NullLogger<SingBoxRuntimeClient>.Instance);
        var outbound = new MasqueOutboundConfig {
            Tag = "router-exit/a", Server = "192.0.2.1", ServerPort = 443,
            PrivateKey = "private", PublicKey = "public",
            Tls = new ClientTlsConfig { Enabled = true, ServerName = "sni.test" }
        };
        var endpoint = new WireGuardEndpointConfig {
            Tag = "router-exit/wg", System = false,
            Address = ["172.16.0.2/32"], PrivateKey = "key", Peers = []
        };
        await client.PutOutboundAsync(outbound, CancellationToken.None);
        await client.DeleteOutboundAsync(outbound.Tag, CancellationToken.None);
        await client.PutEndpointAsync(endpoint, CancellationToken.None);
        await client.DeleteEndpointAsync(endpoint.Tag, CancellationToken.None);

        var outboundPut = Assert.Single(requests, request => request.Method == "PUT" &&
                                                             request.Path == "/runtime/outbounds/router-exit%2Fa");
        using (var json = JsonDocument.Parse(outboundPut.Body)) {
            Assert.Equal("masque", json.RootElement.GetProperty("type").GetString());
            Assert.Equal("sni.test", json.RootElement.GetProperty("tls").GetProperty("server_name").GetString());
        }

        Assert.StartsWith("application/json", outboundPut.ContentType, StringComparison.Ordinal);
        Assert.Contains(requests, request => request.Method == "DELETE" &&
                                             request.Path == "/runtime/outbounds/router-exit%2Fa");

        var endpointPut = Assert.Single(requests, request => request.Method == "PUT" &&
                                                             request.Path == "/runtime/endpoints/router-exit%2Fwg");
        using (var json = JsonDocument.Parse(endpointPut.Body))
            Assert.Equal("wireguard", json.RootElement.GetProperty("type").GetString());
        Assert.Contains(requests, request => request.Method == "DELETE" &&
                                             request.Path == "/runtime/endpoints/router-exit%2Fwg");
    }

    [Fact]
    public async Task Raw_external_outbound_injects_runtime_tag_and_keeps_protocol_type() {
        using var client = new SingBoxRuntimeClient($"http://127.0.0.1:{Port}", _secret,
            NullLogger<SingBoxRuntimeClient>.Instance);
        var outbound = new RawExternalOutboundConfig {
            Tag = "router-exit-external",
            RawJson = "{\"type\":\"hysteria2\",\"server\":\"proxy.test\",\"server_port\":443,\"tag\":\"source\"}"
        };

        await client.PutOutboundAsync(outbound, CancellationToken.None);

        var request = Assert.Single(requests, item => item.Method == "PUT" &&
                                                      item.Path == "/runtime/outbounds/router-exit-external");
        Assert.StartsWith("application/json", request.ContentType, StringComparison.Ordinal);
        using var json = JsonDocument.Parse(request.Body);
        Assert.Equal("hysteria2", json.RootElement.GetProperty("type").GetString());
        Assert.Equal("router-exit-external", json.RootElement.GetProperty("tag").GetString());
        Assert.Equal("proxy.test", json.RootElement.GetProperty("server").GetString());
    }

    [Fact]
    public async Task GetFailovers_ParsesRuntimeSnapshotAndUsesPinnedRoutes() {
        using var client = new SingBoxRuntimeClient($"http://127.0.0.1:{Port}", _secret,
            NullLogger<SingBoxRuntimeClient>.Instance);
        var failovers = await client.GetFailoversAsync();
        Assert.Empty(failovers);
        Assert.Contains(requests, request => request.Method == "GET" &&
                                             request.Path == "/runtime/outbounds/failover");
    }

    [Theory]
    [InlineData(400)]
    [InlineData(409)]
    public async Task RuntimeExitApiErrors_Throw(int status) {
        responseStatus = status;
        using var client = new SingBoxRuntimeClient($"http://127.0.0.1:{Port}", _secret,
            NullLogger<SingBoxRuntimeClient>.Instance);
        await Assert.ThrowsAsync<SingBoxRuntimeClient.SingBoxRuntimeException>(() =>
            client.PutOutboundAsync(new DirectOutboundConfig { Tag = "router-exit-test" }, CancellationToken.None));
    }

    [Theory]
    [InlineData(400)]
    [InlineData(409)]
    public async Task RuntimeApiErrors_Throw(int status) {
        responseStatus = status;
        using var client = new SingBoxRuntimeClient($"http://127.0.0.1:{Port}", _secret,
            NullLogger<SingBoxRuntimeClient>.Instance);
        await Assert.ThrowsAsync<SingBoxRuntimeClient.SingBoxRuntimeException>(() =>
            client.PutRouteAsync([], "router-block"));
    }

    [Fact]
    public async Task WrongSecret_Throws() {
        using var client = new SingBoxRuntimeClient($"http://127.0.0.1:{Port}", "wrong",
            NullLogger<SingBoxRuntimeClient>.Instance);
        await Assert.ThrowsAsync<SingBoxRuntimeClient.SingBoxRuntimeException>(() =>
            client.ReplaceInboundUsersAsync("hy2-4443", [new RuntimeUserDto { Username = "a" }]));
    }
}