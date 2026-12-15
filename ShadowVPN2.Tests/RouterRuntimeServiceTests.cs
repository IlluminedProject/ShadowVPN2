using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.SingBox;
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
    public async Task Rehydration_with_the_same_configuration_restores_every_selected_outbound() {
        await using var api = new SelectorApi();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = timeout.Token;
        var (config, compilation, localNodeId) = Compile(true);
        var options = Options.Create(new LocalConfiguration { NodeId = localNodeId });
        using var runtime = CreateRuntime(localNodeId, api.Endpoint);
        await using var extension = new RouterSingBoxExtension(null!, options, api.Endpoint, new RouterRouteCompiler(),
            runtime, null!, null!, null!);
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
            new Dictionary<Guid, EntityWarpAccount>(), null, "relay", "password", 1080, "secret", _ => null,
            Path.GetTempPath());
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

        public async ValueTask DisposeAsync() {
            listener.Close();
            await server;
        }

        private async Task ServeAsync() {
            while (listener.IsListening) {
                HttpListenerContext context;
                try { context = await listener.GetContextAsync(); }
                catch (Exception exception) when (!listener.IsListening &&
                                                  exception is HttpListenerException or ObjectDisposedException) {
                    return;
                }

                try {
                    var path = context.Request.Url!.AbsolutePath;
                    if (path == "/runtime/outbounds/selectors") {
                        using var payload = await JsonDocument.ParseAsync(context.Request.InputStream);
                        Selected.Clear();
                        foreach (var selector in payload.RootElement.GetProperty("selectors").EnumerateArray()) {
                            Selected[selector.GetProperty("tag").GetString()!] =
                                selector.GetProperty("default").GetString()!;
                        }
                    }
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