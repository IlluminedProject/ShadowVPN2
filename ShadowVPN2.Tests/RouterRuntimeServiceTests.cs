using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Data.SingBox.Models;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Infrastructure.Configurations;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class RouterRuntimeServiceTests {
    [Fact]
    public void Runtime_snapshot_serializes_compiled_raw_external_outbounds() {
        var raw = new RawExternalOutboundConfig {
            Tag = "router-exit-test", RawJson = "{\"type\":\"vless\",\"server\":\"proxy.example\",\"server_port\":443}"
        };
        var compilation = new RouterCompilation([raw], [], [], [], [], new Dictionary<Guid, string>(), [],
            null, [], new Dictionary<string, RouterOutboundDisplay>());
        var router = new RouterConfiguration();
        using var runtime = new RouterRuntimeService(Options.Create(new LocalConfiguration { NodeId = Guid.NewGuid() }),
            null!, null!, NullLogger<RouterRuntimeService>.Instance);

        runtime.SetConfiguration(compilation, router, "topology");

        Assert.NotNull(runtime.State);
    }

    [Fact]
    public async Task Runtime_status_maps_native_failover_snapshot_without_socks_probes() {
        var node = new EntityClusterNode { Id = "EntityClusterNodes/1", NodeId = Guid.NewGuid(), Name = "local" };
        var exit = new RouterExit { Name = "direct", Target = new LocalDirectExitTarget() };
        var policy = new RouterPolicy { Name = "Europe", Tiers = [new RouterPolicyTier { Include = ["type:direct"] }] };
        var router = new RouterConfiguration {
            Enabled = true, Exits = [exit], Policies = [policy],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Policy, TargetId = policy.Id }
        };
        var compilation = new RouterRouteCompiler().Compile(router, node.NodeId, [node],
            new Dictionary<Guid, EntityWarpAccount>(), null, "relay", "secret", _ => null, []);
        var payload = JsonSerializer.Serialize(new {
            failovers = new[] {
                new {
                    tag = $"router-policy-{policy.Id:N}", runtime = true, selected = $"router-exit-{exit.Id:N}",
                    active_tier = 1, fallback_active = false, last_switch_at = "2026-12-24T10:00:00Z",
                    tiers = new[] {
                        new {
                            index = 0, mode = "urltest", candidates = new[] {
                                new {
                                    tag = $"router-exit-{exit.Id:N}", status = "healthy", delay_ms = 17,
                                    consecutive_fails = 0, consecutive_successes = 4,
                                    last_check_at = "2026-12-24T10:00:00Z", last_error = ""
                                }
                            }
                        }
                    }
                }
            }
        });
        await using var api = new FailoverApi(payload);
        using var runtime = new RouterRuntimeService(Options.Create(new LocalConfiguration { NodeId = node.NodeId }),
            new RouterRuntimeClient(api.Endpoint), null!, NullLogger<RouterRuntimeService>.Instance);

        runtime.SetConfiguration(compilation, router, "topology");
        var refresh =
            typeof(RouterRuntimeService).GetMethod("RefreshStateAsync",
                BindingFlags.Instance | BindingFlags.NonPublic)!;
        await (Task)refresh.Invoke(runtime, [CancellationToken.None])!;

        var status = Assert.Single(runtime.State.Routes, route => route.PolicyId == policy.Id);
        Assert.Equal(policy.Id, status.PolicyId);
        Assert.Equal("router-exit-" + exit.Id.ToString("N"), status.SelectedOutbound);
        Assert.False(status.FallbackActive);
        var exitStatus = Assert.Single(runtime.State.Exits);
        Assert.True(exitStatus.Available);
        Assert.Equal(17, exitStatus.DelayMilliseconds);
        Assert.Equal("GET", api.Method);
        Assert.Equal("/runtime/outbounds/failover", api.Path);
    }

    [Fact]
    public async Task Hydration_skips_empty_failover_put_and_deletes_stale_failovers_after_route_put() {
        var node = new EntityClusterNode { Id = "EntityClusterNodes/1", NodeId = Guid.NewGuid(), Name = "local" };
        var router = new RouterConfiguration
            { Enabled = true, DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Local } };
        var compilation = new RouterRouteCompiler().Compile(router, node.NodeId, [node],
            new Dictionary<Guid, EntityWarpAccount>(), null, "relay", "secret", _ => null, []);
        await using var api =
            new FailoverApi("{\"failovers\":[{\"tag\":\"router-policy-stale\",\"runtime\":true,\"tiers\":[]}]}");
        using var runtime = new RouterRuntimeService(Options.Create(new LocalConfiguration { NodeId = node.NodeId }),
            new RouterRuntimeClient(api.Endpoint), null!, NullLogger<RouterRuntimeService>.Instance);
        await using var extension = new RouterSingBoxExtension(null!,
            Options.Create(new LocalConfiguration { NodeId = node.NodeId }),
            api.Endpoint, new RouterRouteCompiler(), runtime, null!, null!, null!);
        using var client = new SingBoxRuntimeClient(api.Endpoint, NullLogger<SingBoxRuntimeClient>.Instance);

        await extension.HydrateRuntimeAsync(client, compilation, router, "topology", CancellationToken.None);

        Assert.DoesNotContain(api.Operations,
            operation => operation.StartsWith("PUT /runtime/outbounds/failover", StringComparison.Ordinal));
        var routeIndex = api.Operations.IndexOf("PUT /runtime/route");
        var deleteIndex = api.Operations.IndexOf("DELETE /runtime/outbounds/failover/router-policy-stale");
        Assert.True(routeIndex >= 0 && deleteIndex > routeIndex);
    }

    private sealed class FailoverApi : IAsyncDisposable {
        private readonly HttpListener listener = new();
        private readonly Task server;

        public FailoverApi(string payload) {
            listener.Prefixes.Add($"http://{Endpoint.Address}/");
            listener.Start();
            server = Task.Run(async () => {
                while (listener.IsListening) {
                    HttpListenerContext context;
                    try { context = await listener.GetContextAsync(); }
                    catch (Exception exception) when (exception is HttpListenerException or ObjectDisposedException) {
                        return;
                    }

                    Method = context.Request.HttpMethod;
                    Path = context.Request.Url!.AbsolutePath;
                    Operations.Add($"{Method} {Path}");
                    var bytes = Encoding.UTF8.GetBytes(payload);
                    context.Response.ContentType = "application/json";
                    context.Response.ContentLength64 = bytes.Length;
                    await context.Response.OutputStream.WriteAsync(bytes);
                    context.Response.Close();
                }
            });
        }

        public SingBoxRuntimeEndpoint Endpoint { get; } = new();
        public string Method { get; private set; } = string.Empty;
        public string Path { get; private set; } = string.Empty;
        public List<string> Operations { get; } = [];

        public async ValueTask DisposeAsync() {
            listener.Close();
            await server;
        }
    }
}