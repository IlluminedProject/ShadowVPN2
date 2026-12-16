using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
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
    public async Task One_timeout_keeps_the_last_delay_and_two_failures_block_the_route() {
        await using var api = new SelectorApi();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = timeout.Token;
        var (config, compilation, localNodeId) = Compile();
        using var runtime = CreateRuntime(localNodeId, api.Endpoint);
        runtime.SetConfiguration(compilation, config, "topology");
        var exitTag = compilation.ExitOutboundTags[Assert.Single(config.Exits).Id];

        await runtime.ProbeGenerationAsync((_, _, _, _) => Task.FromResult(37), ct);
        Assert.Equal(exitTag, api.Selected["router-default"]);

        await runtime.ProbeGenerationAsync((_, _, _, _) => Task.FromException<int>(new TaskCanceledException()), ct);
        Assert.Equal(exitTag, api.Selected["router-default"]);
        var exit = Assert.Single(runtime.State.Exits);
        Assert.True(exit.Available);
        Assert.Equal(37, exit.DelayMilliseconds);
        Assert.False(Assert.Single(runtime.State.Routes).FallbackActive);

        await runtime.ProbeGenerationAsync((_, _, _, _) => Task.FromException<int>(new HttpRequestException()), ct);
        Assert.Equal(RouterRouteCompiler.BlockTag, api.Selected["router-default"]);
        Assert.False(Assert.Single(runtime.State.Exits).Available);
        Assert.True(Assert.Single(runtime.State.Routes).FallbackActive);
    }

    [Fact]
    public async Task Hydration_puts_dependencies_before_exits_then_rules_selectors_and_route() {
        await using var api = new SelectorApi();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var local = new EntityClusterNode { Id = "EntityClusterNodes/1", NodeId = Guid.NewGuid(), Name = "local" };
        var router = new RouterConfiguration {
            Enabled = true,
            DefaultProbeUrl = "https://probe.test/ping",
            Exits = [
                new RouterExit {
                    Id = Guid.NewGuid(), Name = "live",
                    Target = new LocalDirectExitTarget()
                }
            ],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Exit }
        };
        router.DefaultRoute.TargetId = router.Exits[0].Id;
        var compilation = new RouterRouteCompiler().Compile(router, local.NodeId, [local],
            new Dictionary<Guid, EntityWarpAccount>(), new Dictionary<Guid, EntityExternalProxy>(), null,
            "relay", "password", 1080, "secret", _ => null, Path.GetTempPath());
        using var runtime = CreateRuntime(local.NodeId, api.Endpoint);
        await using var extension = new RouterSingBoxExtension(null!, Options.Create(new LocalConfiguration {
            NodeId = local.NodeId
        }), api.Endpoint, new RouterRouteCompiler(), runtime, null!, null!, null!, null!);
        using var client = new SingBoxRuntimeClient(api.Endpoint, NullLogger<SingBoxRuntimeClient>.Instance);

        await extension.HydrateRuntimeAsync(client, compilation, router, "topology", timeout.Token);

        Assert.Equal(new[] {
            "PUT /runtime/outbounds/router-exit-" + router.Exits[0].Id.ToString("N"),
            "PUT /runtime/outbounds/selectors", "PUT /runtime/route"
        }, api.Operations);
    }

    [Fact]
    public async Task HasRuntimeChanges_detects_outbound_parameter_and_warp_slot_rotation() {
        await using var api = new SelectorApi();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var local = new EntityClusterNode { Id = "EntityClusterNodes/1", NodeId = Guid.NewGuid(), Name = "local" };
        var router = new RouterConfiguration { Enabled = true, DefaultProbeUrl = "https://probe.test/ping" };
        var exit = new RouterExit { Name = "local", Target = new LocalDirectExitTarget { RoutingMark = 1 } };
        router.Exits.Add(exit);
        router.DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Exit, TargetId = exit.Id };
        var compiler = new RouterRouteCompiler();
        var extension = CreateExtension(local, api.Endpoint, compiler);
        using var client = new SingBoxRuntimeClient(api.Endpoint, NullLogger<SingBoxRuntimeClient>.Instance);

        var initial = Compile(router, local, compiler, null, api.Endpoint);
        await extension.HydrateRuntimeAsync(client, initial, router, "topology", timeout.Token);
        exit.Target = new LocalDirectExitTarget { RoutingMark = 42 };
        var changed = Compile(router, local, compiler, null, api.Endpoint);
        SetCompilation(extension, changed, router);
        Assert.True(await extension.HasRuntimeChangesAsync(timeout.Token));
        api.Operations.Clear();
        await extension.ApplyRuntimeDiffAsync(client, timeout.Token);
        Assert.Contains("PUT /runtime/outbounds/router-exit-" + exit.Id.ToString("N"), api.Operations);
        Assert.Contains("PUT /runtime/outbounds/selectors", api.Operations);

        var warp = new RouterExit { Name = "warp", Target = new LocalWarpExitTarget() };
        router.Exits.Add(warp);
        router.DefaultRoute.TargetId = warp.Id;
        var stateA = WarpState("slot-a");
        var warpA = Compile(router, local, compiler, stateA, api.Endpoint);
        SetCompilation(extension, warpA, router);
        Assert.True(await extension.HasRuntimeChangesAsync(timeout.Token));
        await extension.ApplyRuntimeDiffAsync(client, timeout.Token);
        api.Operations.Clear();
        var stateB = WarpState("slot-b");
        var warpB = Compile(router, local, compiler, stateB, api.Endpoint);
        SetCompilation(extension, warpB, router);
        Assert.True(await extension.HasRuntimeChangesAsync(timeout.Token));
        await extension.ApplyRuntimeDiffAsync(client, timeout.Token);
        Assert.Contains(api.Operations, operation =>
            operation.StartsWith("PUT /runtime/endpoints/router-exit-", StringComparison.Ordinal) ||
            operation.StartsWith("PUT /runtime/outbounds/router-exit-", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Runtime_diff_updates_outer_then_inner_cascades_and_deletes_inner_first() {
        await using var api = new SelectorApi();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var local = new EntityClusterNode { Id = "EntityClusterNodes/1", NodeId = Guid.NewGuid(), Name = "local" };
        var router = new RouterConfiguration { Enabled = true, DefaultProbeUrl = "https://probe.test/ping" };
        var outer = new RouterExit { Name = "outer", Target = new LocalDirectExitTarget { RoutingMark = 1 } };
        var inner = new RouterExit { Name = "inner", Target = new LocalDirectExitTarget { RoutingMark = 2 } };
        router.Exits.AddRange([outer, inner]);
        var group = new RouterGroup { Name = "cascade", ExitIds = [outer.Id, inner.Id] };
        router.Groups.Add(group);
        router.DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Group, TargetId = group.Id };
        var compiler = new RouterRouteCompiler();
        var extension = CreateExtension(local, api.Endpoint, compiler);
        using var client = new SingBoxRuntimeClient(api.Endpoint, NullLogger<SingBoxRuntimeClient>.Instance);

        var outerTag = "router-exit-" + outer.Id.ToString("N");
        var innerTag = "router-exit-" + inner.Id.ToString("N");
        var initial = Compile(router, local, compiler, null, api.Endpoint);
        initial = WithMasqueDependency(initial, outerTag, innerTag);
        await extension.HydrateRuntimeAsync(client, initial, router, "topology", timeout.Token);
        Assert.True(api.Operations.ToArray().ToList().IndexOf("PUT /runtime/outbounds/" + outerTag) <
                    api.Operations.ToArray().ToList().IndexOf("PUT /runtime/outbounds/" + innerTag));

        api.Operations.Clear();
        outer.Target = new LocalDirectExitTarget { RoutingMark = 77 };
        var changed = WithMasqueDependency(Compile(router, local, compiler, null, api.Endpoint), outerTag, innerTag);
        SetCompilation(extension, changed, router);
        Assert.True(await extension.HasRuntimeChangesAsync(timeout.Token));
        await extension.ApplyRuntimeDiffAsync(client, timeout.Token);
        var updates = api.Operations.ToArray();
        Assert.Contains("PUT /runtime/outbounds/" + outerTag, updates);
        Assert.Contains("PUT /runtime/outbounds/" + innerTag, updates);
        Assert.True(Array.IndexOf(updates, "PUT /runtime/outbounds/" + outerTag) <
                    Array.IndexOf(updates, "PUT /runtime/outbounds/" + innerTag));
        Assert.Contains("PUT /runtime/outbounds/selectors", updates);

        api.Operations.Clear();
        router.Exits.Clear();
        router.DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Local };
        var removed = Compile(router, local, compiler, null, api.Endpoint);
        SetCompilation(extension, removed, router);
        Assert.True(await extension.HasRuntimeChangesAsync(timeout.Token));
        await extension.ApplyRuntimeDiffAsync(client, timeout.Token);
        var deletes = api.Operations.ToArray();
        Assert.True(Array.IndexOf(deletes, "DELETE /runtime/outbounds/" + innerTag) <
                    Array.IndexOf(deletes, "DELETE /runtime/outbounds/" + outerTag));
    }

    [Fact]
    public async Task Rehydration_with_the_same_configuration_restores_every_selected_outbound() {
        await using var api = new SelectorApi();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = timeout.Token;
        var (config, compilation, localNodeId) = Compile(true);
        var options = Options.Create(new LocalConfiguration { NodeId = localNodeId });
        using var runtime = CreateRuntime(localNodeId, api.Endpoint);
        await using var extension = new RouterSingBoxExtension(null!, options, api.Endpoint, new RouterRouteCompiler(),
            runtime, null!, null!, null!, null!);
        using var client = new SingBoxRuntimeClient(api.Endpoint, NullLogger<SingBoxRuntimeClient>.Instance);

        await extension.HydrateRuntimeAsync(client, compilation, config, "topology", ct);
        var primaryTag = compilation.ExitOutboundTags[config.Exits[0].Id];
        var backupTag = compilation.ExitOutboundTags[config.Exits[1].Id];
        Assert.All(compilation.Selectors, selector => Assert.Equal(primaryTag, api.Selected[selector.Tag]));

        Task<int> Probe(string tag, string url, int timeoutMs, CancellationToken token) {
            return Task.FromResult(tag == backupTag ? 10 : 100);
        }

        await runtime.ProbeGenerationAsync(Probe, ct);
        Assert.All(compilation.Selectors, selector => Assert.Equal(backupTag, api.Selected[selector.Tag]));

        // Reinstalling the selectors resets the process to the configured defaults.
        await extension.HydrateRuntimeAsync(client, compilation, config, "topology", ct);
        Assert.All(compilation.Selectors, selector => Assert.Equal(backupTag, api.Selected[selector.Tag]));
    }

    private static RouterSingBoxExtension CreateExtension(EntityClusterNode local, SingBoxRuntimeEndpoint endpoint,
        RouterRouteCompiler compiler) {
        return new RouterSingBoxExtension(null!, Options.Create(new LocalConfiguration { NodeId = local.NodeId }),
            endpoint, compiler, CreateRuntime(local.NodeId, endpoint), null!, null!, null!, null!);
    }

    private static RouterCompilation Compile(RouterConfiguration router, EntityClusterNode local,
        RouterRouteCompiler compiler, NodeWarpState? warpState, SingBoxRuntimeEndpoint endpoint) {
        var accounts = new Dictionary<Guid, EntityWarpAccount>();
        if (warpState != null) {
            foreach (var slot in warpState.ActivePool) {
                accounts[slot.AccountId] = new EntityWarpAccount {
                    Id = $"EntityWarpAccounts/{slot.AccountId:N}", Name = slot.AccountId.ToString("N"),
                    WireGuardPrivateKey = "private", WireGuardPeerPublicKey = "public",
                    WireGuardIpv4 = "172.16.0.2", MasquePrivateKey = "masque-private",
                    MasquePeerPublicKey = "masque-public", MasqueIpv4 = "172.16.0.3"
                };
            }
        }

        return compiler.Compile(router, local.NodeId, [local], accounts, new Dictionary<Guid, EntityExternalProxy>(),
            warpState, "relay", "password", endpoint.ProbePort, endpoint.Secret, _ => null, Path.GetTempPath());
    }

    private static NodeWarpState WarpState(string tag) {
        var accountId = Guid.NewGuid();
        return new NodeWarpState {
            ActivePool = [
                new NodeWarpPoolSlot(accountId, WarpScanProtocol.WireGuard,
                    tag == "slot-a" ? "198.51.100.1" : "198.51.100.2", 2408, null, null, null, null, null, null)
            ]
        };
    }

    private static RouterCompilation WithMasqueDependency(RouterCompilation compilation, string outerTag,
        string innerTag) {
        var outbounds = compilation.Outbounds.ToList();
        outbounds.RemoveAll(item => item.Tag == innerTag);
        outbounds.Add(new MasqueOutboundConfig {
            Tag = innerTag, Server = "192.0.2.10", ServerPort = 443,
            PrivateKey = "private", PublicKey = "public", Detour = outerTag
        });
        return compilation with { Outbounds = outbounds };
    }

    private static void SetCompilation(RouterSingBoxExtension extension, RouterCompilation compilation,
        RouterConfiguration router) {
        var fields = typeof(RouterSingBoxExtension).GetFields(BindingFlags.Instance |
                                                              BindingFlags.NonPublic);
        fields.Single(field => field.Name == "compilation").SetValue(extension, compilation);
        fields.Single(field => field.Name == "pendingRouter").SetValue(extension, router);
        fields.Single(field => field.Name == "lastConfigJson").SetValue(extension, "topology");
    }

    private static RouterRuntimeService CreateRuntime(Guid nodeId, SingBoxRuntimeEndpoint endpoint) {
        return new RouterRuntimeService(Options.Create(new LocalConfiguration { NodeId = nodeId }),
            new RouterRuntimeClient(endpoint), null!,
            NullLogger<RouterRuntimeService>.Instance);
    }

    private static (RouterConfiguration Config, RouterCompilation Compilation, Guid LocalNodeId) Compile(
        bool includeBackup = false) {
        var local = new EntityClusterNode { Id = "EntityClusterNodes/1", NodeId = Guid.NewGuid(), Name = "local" };
        var config = new RouterConfiguration { Enabled = true, DefaultProbeUrl = "https://probe.test/ping" };
        config.Exits.Add(new RouterExit { Name = "primary", Target = new LocalDirectExitTarget() });
        if (includeBackup) {
            config.Exits.Add(new RouterExit { Name = "backup", Target = new LocalDirectExitTarget() });
            var group = new RouterGroup { Name = "exits", ExitIds = config.Exits.Select(exit => exit.Id).ToList() };
            config.Groups.Add(group);
            config.DefaultRoute = new RouterRoute {
                Kind = RouterRouteKind.Group, TargetId = group.Id, FailureAction = RouterFailureAction.Block
            };
            config.Rules.Add(new RouterRule
                { Enabled = true, Domains = ["example.test"], Route = config.DefaultRoute });
        }
        else {
            config.DefaultRoute = new RouterRoute {
                Kind = RouterRouteKind.Exit, TargetId = config.Exits[0].Id, FailureAction = RouterFailureAction.Block
            };
        }

        var compilation = new RouterRouteCompiler().Compile(config, local.NodeId, [local],
            new Dictionary<Guid, EntityWarpAccount>(), new Dictionary<Guid, EntityExternalProxy>(), null,
            "relay", "password", 1080, "secret", _ => null, Path.GetTempPath());
        return (config, compilation, local.NodeId);
    }

    private sealed class SelectorApi : IAsyncDisposable {
        private readonly HttpListener listener = new();
        private readonly Task server;

        public SelectorApi() {
            listener.Prefixes.Add($"http://{Endpoint.Address}/");
            listener.Start();
            server = ServeAsync();
        }

        public SingBoxRuntimeEndpoint Endpoint { get; } = new();
        public ConcurrentDictionary<string, string> Selected { get; } = new();
        public ConcurrentQueue<string> Operations { get; } = new();
        public ConcurrentDictionary<string, string> RuntimeOutboundBodies { get; } = new();
        public ConcurrentDictionary<string, string> RuntimeEndpointBodies { get; } = new();

        public async ValueTask DisposeAsync() {
            listener.Close();
            await server;
        }

        private async Task ServeAsync() {
            while (listener.IsListening) {
                HttpListenerContext context;
                try { context = await listener.GetContextAsync(); }
                catch (Exception exception) when (exception is HttpListenerException or ObjectDisposedException) {
                    return;
                }

                try {
                    var path = context.Request.Url!.AbsolutePath;
                    if (path.StartsWith("/runtime/outbounds/", StringComparison.Ordinal) &&
                        path != "/runtime/outbounds/selectors") {
                        Operations.Enqueue($"{context.Request.HttpMethod} {path}");
                        var tag = Uri.UnescapeDataString(path["/runtime/outbounds/".Length..]);
                        if (context.Request.HttpMethod == "PUT") {
                            using var reader = new StreamReader(context.Request.InputStream);
                            RuntimeOutboundBodies[tag] = await reader.ReadToEndAsync();
                        }
                        else if (context.Request.HttpMethod == "DELETE") RuntimeOutboundBodies.TryRemove(tag, out _);
                    }
                    else if (path == "/runtime/outbounds/selectors") {
                        Operations.Enqueue($"{context.Request.HttpMethod} {path}");
                        using var payload = await JsonDocument.ParseAsync(context.Request.InputStream);
                        Selected.Clear();
                        foreach (var selector in payload.RootElement.GetProperty("selectors").EnumerateArray()) {
                            Selected[selector.GetProperty("tag").GetString()!] =
                                selector.GetProperty("default").GetString()!;
                        }
                    }
                    else if (path.StartsWith("/runtime/endpoints/", StringComparison.Ordinal)) {
                        Operations.Enqueue($"{context.Request.HttpMethod} {path}");
                        var tag = Uri.UnescapeDataString(path["/runtime/endpoints/".Length..]);
                        if (context.Request.HttpMethod == "PUT") {
                            using var reader = new StreamReader(context.Request.InputStream);
                            RuntimeEndpointBodies[tag] = await reader.ReadToEndAsync();
                        }
                        else if (context.Request.HttpMethod == "DELETE") RuntimeEndpointBodies.TryRemove(tag, out _);
                    }
                    else if (path == "/runtime/route") Operations.Enqueue($"{context.Request.HttpMethod} {path}");
                    else if (path.StartsWith("/runtime/rule-sets/", StringComparison.Ordinal))
                        Operations.Enqueue($"{context.Request.HttpMethod} {path}");
                    else if (path.StartsWith("/proxies/", StringComparison.Ordinal)) {
                        using var payload = await JsonDocument.ParseAsync(context.Request.InputStream);
                        Selected[path["/proxies/".Length..]] = payload.RootElement.GetProperty("name").GetString()!;
                    }

                    context.Response.StatusCode = 204;
                }
                finally { context.Response.Close(); }
            }
        }
    }
}