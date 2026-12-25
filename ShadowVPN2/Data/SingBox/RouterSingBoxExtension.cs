using System.Net.NetworkInformation;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;
using Raven.Client.Documents;
using ShadowVPN2.Contracts.Infrastructure.Extensions;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Data.SingBox.Models;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Infrastructure.Configurations;

namespace ShadowVPN2.Data.SingBox;

public sealed class RouterSingBoxExtension(
    IDocumentStore documentStore,
    IOptions<LocalConfiguration> localConfiguration,
    SingBoxRuntimeEndpoint runtimeEndpoint,
    RouterRouteCompiler compiler,
    RouterRuntimeService runtimeService,
    RouterRuleSetSynchronizer ruleSetSynchronizer,
    WarpAccountService warpAccountService,
    NodeWarpPoolService warpPoolService) : ISingBoxExtension {
    public const string RuleSetDirectory = "/data/router/rulesets";
    private RouterCompilation? appliedCompilation;
    private RouterConfiguration? appliedRouter;
    private Dictionary<string, RouterRuleSetFormat> appliedRuleSetFormats = new();
    private Dictionary<string, byte[]> appliedRuleSetPayloads = new();
    private string? appliedTopologyJson;
    private RouterCompilation? compilation;
    private string? lastConfigJson;
    private RouterConfiguration? pendingRouter;

    internal bool HasUnavailableRuleSetArtifacts { get; private set; }

    public async Task ConfigureAsync(SingBoxContext context, CancellationToken cancellationToken) {
        using var session = documentStore.OpenAsyncSession();
        var global =
            await session.LoadAsync<EntityGlobalConfiguration>(EntityGlobalConfiguration.ConfigurationDocumentId,
                cancellationToken)
            ?? new EntityGlobalConfiguration();
        var nodes = await session.Advanced.LoadStartingWithAsync<EntityClusterNode>("EntityClusterNodes/",
            pageSize: int.MaxValue, token: cancellationToken).Then(entities => entities.ToList());
        var router = global.Router;
        var localNodeId = localConfiguration.Value.NodeId;
        var applicableRules = RouterRouteCompiler.ParseApplicableRules(router, localNodeId);
        HasUnavailableRuleSetArtifacts = false;
        IReadOnlyList<RouterRuntimeRuleSet> ruleSets = [];
        if (applicableRules.Any(item => item.Targets.RuleSetReferences.Count != 0)) {
            ruleSets = await ruleSetSynchronizer.MaterializeAsync(router.RuleSetSources, RuleSetDirectory,
                applicableRules.SelectMany(item => item.Targets.RuleSetReferences), cancellationToken,
                () => HasUnavailableRuleSetArtifacts = true);
        }

        var localWarpState = warpPoolService.State;
        var warpAccountIds = localWarpState?.AccountIds ?? [];
        var warpAccounts = await warpAccountService.LoadAsync(warpAccountIds, cancellationToken);
        compilation = compiler.Compile(router, localNodeId, nodes, warpAccounts,
            localWarpState, global.RouterSecrets.RelayUsername, global.RouterSecrets.RelayPassword,
            FindInterface, ruleSets, applicableRules);

        pendingRouter = router.Enabled ? router : null;
        if (!router.Enabled) {
            context.Config.Route ??= new SingBoxRouteConfig();
            context.Config.Experimental ??= new SingBoxExperimentalConfig();
            context.Config.Experimental.ClashApi ??= new SingBoxClashApiConfig {
                ExternalController = runtimeEndpoint.Address, Secret = runtimeEndpoint.Secret
            };
            return;
        }

        context.Config.Inbounds.AddRange(compilation.Inbounds);
        context.Config.Endpoints.AddRange(compilation.Endpoints.Where(endpoint => !IsRuntimeExit(endpoint)));
        context.Config.Outbounds.AddRange(compilation.Outbounds.Where(outbound =>
            outbound.Tag is "direct" or RouterRouteCompiler.LocalTag or RouterRouteCompiler.BlockTag));
        context.Config.Route ??= new SingBoxRouteConfig();
        context.Config.Route.Rules.Clear();
        context.Config.Route.Rules.Add(new SingBoxRouteRule {
            Inbound = [RouterRouteCompiler.RelayInboundTag], Action = "route",
            Outbound = RouterRouteCompiler.BlockTag
        });
        context.Config.Route.RuleSet.Clear();
        context.Config.Route.Final = RouterRouteCompiler.BlockTag;
        context.Config.Experimental ??= new SingBoxExperimentalConfig();
        context.Config.Experimental.ClashApi = new SingBoxClashApiConfig {
            ExternalController = runtimeEndpoint.Address, Secret = runtimeEndpoint.Secret
        };
        lastConfigJson = JsonSerializer.Serialize(nodes.Select(node => new { node.NodeId, node.AwgMeshIp }));
    }

    public Task ApplyAsync(SingBoxContext context, CancellationToken cancellationToken) {
        if (pendingRouter == null || compilation == null) runtimeService.Disable();
        return Task.CompletedTask;
    }

    public ValueTask DisposeAsync() {
        return ValueTask.CompletedTask;
    }

    public async Task<bool> HasRuntimeChangesAsync(CancellationToken ct) {
        if (compilation == null) return appliedCompilation != null;
        var nextPayloads = await ReadRuleSetPayloadsAsync(compilation, ct);
        if (appliedCompilation == null || appliedRuleSetPayloads.Count != nextPayloads.Count ||
            !RuleSetPayloadsEqual(appliedRuleSetPayloads, nextPayloads) ||
            compilation.RuleSets.Any(ruleSet => !appliedRuleSetFormats.TryGetValue(ruleSet.Tag, out var format) ||
                                                format != ruleSet.Format)) return true;
        var appliedRuntimeOutbounds = appliedCompilation.Outbounds.Where(IsRuntimeExit).ToList();
        var nextRuntimeOutbounds = compilation.Outbounds.Where(IsRuntimeExit).ToList();
        var appliedRuntimeEndpoints = appliedCompilation.Endpoints.Where(IsRuntimeExit).ToList();
        var nextRuntimeEndpoints = compilation.Endpoints.Where(IsRuntimeExit).ToList();
        return !JsonEqual(appliedCompilation.Failovers, compilation.Failovers) ||
               !JsonEqual(appliedCompilation.Rules, compilation.Rules) ||
               !RuntimeOutboundsEqual(appliedRuntimeOutbounds, nextRuntimeOutbounds) ||
               !JsonEqual(appliedRuntimeEndpoints, nextRuntimeEndpoints, SingBoxService.SerializerOptions) ||
               appliedCompilation.Final != compilation.Final || !JsonEqual(appliedRouter, pendingRouter) ||
               lastConfigJson != appliedTopologyJson;
    }

    public async Task HydrateRuntimeAsync(SingBoxRuntimeClient runtimeClient, CancellationToken ct) {
        if (compilation == null || pendingRouter == null) {
            runtimeService.Disable();
            appliedCompilation = null;
            appliedRuleSetPayloads.Clear();
            appliedRuleSetFormats.Clear();
            return;
        }

        await HydrateRuntimeAsync(runtimeClient, compilation, pendingRouter, lastConfigJson ?? string.Empty, ct);
    }

    internal async Task HydrateRuntimeAsync(SingBoxRuntimeClient runtimeClient, RouterCompilation compiled,
        RouterConfiguration router, string topologyJson, CancellationToken ct) {
        foreach (var runtimeExit in TopologicalRuntimeExits(compiled.Outbounds, compiled.Endpoints))
            if (runtimeExit is OutboundConfig outbound)
                await runtimeClient.PutOutboundAsync(outbound, ct);
            else
                await runtimeClient.PutEndpointAsync((EndpointConfig)runtimeExit, ct);
        var payloads = await ReadRuleSetPayloadsAsync(compiled, ct);
        foreach (var ruleSet in compiled.RuleSets)
            await runtimeClient.PutRuleSetAsync(ruleSet.Tag, ruleSet.Format, payloads[ruleSet.Tag], ct);
        var existingFailovers = await runtimeClient.GetFailoversAsync(ct);
        if (compiled.Failovers.Count > 0) await runtimeClient.PutFailoversAsync(compiled.Failovers, ct);
        await runtimeClient.PutRouteAsync(compiled.Rules, compiled.Final ?? RouterRouteCompiler.BlockTag, ct);
        var failoverTags = compiled.Failovers.Select(failover => failover.Tag).ToHashSet(StringComparer.Ordinal);
        foreach (var failover in existingFailovers.Where(failover => !failoverTags.Contains(failover.Tag)))
            await runtimeClient.DeleteFailoverAsync(failover.Tag, ct);
        await runtimeService.SetConfigurationAsync(compiled, router, topologyJson, ct);
        appliedRuleSetPayloads = payloads;
        appliedRuleSetFormats = compiled.RuleSets.ToDictionary(set => set.Tag, set => set.Format);
        appliedCompilation = compiled;
        appliedRouter = router;
        appliedTopologyJson = topologyJson;
    }

    public async Task ApplyRuntimeDiffAsync(SingBoxRuntimeClient runtimeClient, CancellationToken ct) {
        if (compilation == null || pendingRouter == null) {
            await HydrateRuntimeAsync(runtimeClient, ct);
            return;
        }

        var nextPayloads = await ReadRuleSetPayloadsAsync(compilation, ct);
        var previousFailovers = appliedCompilation?.Failovers.ToDictionary(item => item.Tag) ??
                                new Dictionary<string, FailoverOutboundConfig>();
        var nextFailovers = compilation.Failovers.ToDictionary(item => item.Tag);
        var previous = appliedCompilation;
        var previousEndpoints = previous?.Endpoints.ToDictionary(item => item.Tag) ?? [];
        var nextEndpoints = compilation.Endpoints.ToDictionary(item => item.Tag);
        var previousOutbounds = previous?.Outbounds.Where(IsRuntimeExit).ToDictionary(item => item.Tag) ?? [];
        var nextOutbounds = compilation.Outbounds.Where(IsRuntimeExit).ToDictionary(item => item.Tag);
        var updatedEndpointTags = new HashSet<string>(StringComparer.Ordinal);
        var updatedRuntimeTags = new HashSet<string>(StringComparer.Ordinal);
        var changedOutboundTags = new HashSet<string>(StringComparer.Ordinal);

        foreach (var runtimeExit in TopologicalRuntimeExits(compilation.Outbounds, compilation.Endpoints)) {
            switch (runtimeExit) {
                case EndpointConfig endpoint:
                    if (previousEndpoints.TryGetValue(endpoint.Tag, out var oldEndpoint) &&
                        JsonEqual(oldEndpoint, endpoint) &&
                        !DependsOnUpdatedExit(endpoint, updatedRuntimeTags)) continue;
                    await runtimeClient.PutEndpointAsync(endpoint, ct);
                    updatedEndpointTags.Add(endpoint.Tag);
                    updatedRuntimeTags.Add(endpoint.Tag);
                    break;
                case OutboundConfig outbound:
                    if (previousOutbounds.TryGetValue(outbound.Tag, out var oldOutbound) &&
                        RuntimeOutboundEqual(oldOutbound, outbound) &&
                        !DependsOnUpdatedExit(outbound, updatedRuntimeTags)) continue;
                    await runtimeClient.PutOutboundAsync(outbound, ct);
                    changedOutboundTags.Add(outbound.Tag);
                    updatedRuntimeTags.Add(outbound.Tag);
                    break;
            }
        }

        var addedOrChangedRuleSets = compilation.RuleSets.Where(set =>
            !appliedRuleSetPayloads.TryGetValue(set.Tag, out var payload) ||
            !payload.AsSpan().SequenceEqual(nextPayloads[set.Tag]) ||
            !appliedRuleSetFormats.TryGetValue(set.Tag, out var format) || format != set.Format).ToList();
        foreach (var ruleSet in addedOrChangedRuleSets)
            await runtimeClient.PutRuleSetAsync(ruleSet.Tag, ruleSet.Format, nextPayloads[ruleSet.Tag], ct);
        var changedFailovers = compilation.Failovers.Where(failover =>
                !previousFailovers.TryGetValue(failover.Tag, out var oldFailover) ||
                !JsonEqual(oldFailover, failover) ||
                RuntimeFailoverDependencies(failover).Any(tag => changedOutboundTags.Contains(tag) ||
                                                                 updatedEndpointTags.Contains(tag)) ||
                (failover.Tag.StartsWith(RouterRouteCompiler.RuntimeExitTagPrefix, StringComparison.Ordinal) &&
                 !previousOutbounds.ContainsKey(failover.Tag)))
            .ToList();
        if (changedFailovers.Count > 0) await runtimeClient.PutFailoversAsync(changedFailovers, ct);
        await runtimeClient.PutRouteAsync(compilation.Rules, compilation.Final ?? RouterRouteCompiler.BlockTag, ct);
        foreach (var tag in previousFailovers.Keys.Except(nextFailovers.Keys))
            await runtimeClient.DeleteFailoverAsync(tag, ct);
        var nextRuleSetTags = compilation.RuleSets.Select(set => set.Tag).ToHashSet();
        foreach (var tag in appliedRuleSetPayloads.Keys.Except(nextRuleSetTags))
            await runtimeClient.DeleteRuleSetAsync(tag, ct);
        foreach (var runtimeExit in TopologicalRuntimeExits(
                     previousOutbounds.Values.Where(item => !nextOutbounds.ContainsKey(item.Tag)),
                     previousEndpoints.Values.Where(item =>
                         IsRuntimeExit(item) && !nextEndpoints.ContainsKey(item.Tag)),
                     reverse: true))
            if (runtimeExit is OutboundConfig outbound)
                await runtimeClient.DeleteOutboundAsync(outbound.Tag, ct);
            else
                await runtimeClient.DeleteEndpointAsync(((EndpointConfig)runtimeExit).Tag, ct);
        appliedRuleSetPayloads = nextPayloads;
        appliedRuleSetFormats = compilation.RuleSets.ToDictionary(set => set.Tag, set => set.Format);
        appliedCompilation = compilation;
        appliedRouter = pendingRouter;
        appliedTopologyJson = lastConfigJson;
        runtimeService.SetConfiguration(compilation, pendingRouter, lastConfigJson ?? string.Empty);
    }

    private static async Task<Dictionary<string, byte[]>> ReadRuleSetPayloadsAsync(RouterCompilation value,
        CancellationToken ct) {
        var payloads = new Dictionary<string, byte[]>(value.RuleSets.Count);
        foreach (var ruleSet in value.RuleSets)
            payloads.Add(ruleSet.Tag, await File.ReadAllBytesAsync(ruleSet.Path, ct));
        return payloads;
    }

    private static bool RuleSetPayloadsEqual(IReadOnlyDictionary<string, byte[]> left,
        IReadOnlyDictionary<string, byte[]> right) {
        return left.Count == right.Count &&
               left.All(pair =>
                   right.TryGetValue(pair.Key, out var bytes) &&
                   pair.Value.AsSpan().SequenceEqual(bytes));
    }

    private static bool JsonEqual<T>(T left, T right) {
        return JsonSerializer.Serialize(left, SingBoxRuntimeClient.SerializerOptions) ==
               JsonSerializer.Serialize(right, SingBoxRuntimeClient.SerializerOptions);
    }

    private static bool JsonEqual<T>(T left, T right, JsonSerializerOptions options) {
        return JsonSerializer.Serialize(left, options) == JsonSerializer.Serialize(right, options);
    }

    private static bool RuntimeOutboundsEqual(IReadOnlyList<OutboundConfig> left,
        IReadOnlyList<OutboundConfig> right) {
        return left.Count == right.Count && left.Zip(right).All(pair => RuntimeOutboundEqual(pair.First, pair.Second));
    }

    private static bool RuntimeOutboundEqual(OutboundConfig left, OutboundConfig right) {
        return left.Tag == right.Tag && SerializeRuntimeOutbound(left) == SerializeRuntimeOutbound(right);
    }

    private static string SerializeRuntimeOutbound(OutboundConfig outbound) {
        if (outbound is not RawExternalOutboundConfig raw)
            return JsonSerializer.Serialize<OutboundConfig>(outbound, SingBoxService.SerializerOptions);

        var obj = JsonNode.Parse(raw.RawJson) as JsonObject
                  ?? throw new JsonException("External proxy outbound must be a JSON object");
        obj["tag"] = raw.Tag;
        return obj.ToJsonString(SingBoxService.SerializerOptions);
    }

    private static bool IsRuntimeExit(OutboundConfig outbound) {
        return RouterRouteCompiler.IsRuntimeExitTag(outbound.Tag) && outbound is not FailoverOutboundConfig;
    }

    private static IEnumerable<string> RuntimeFailoverDependencies(FailoverOutboundConfig failover) {
        return failover.Tiers.SelectMany(tier => tier.Outbounds);
    }

    private static bool IsRuntimeExit(EndpointConfig endpoint) {
        return RouterRouteCompiler.IsRuntimeExitTag(endpoint.Tag) &&
               endpoint is WireGuardEndpointConfig { System: false };
    }


    private static bool DependsOnUpdatedExit(OutboundConfig outbound, IReadOnlySet<string> updatedTags) {
        return RuntimeExitDependencies(outbound).Any(updatedTags.Contains);
    }

    private static bool DependsOnUpdatedExit(EndpointConfig endpoint, IReadOnlySet<string> updatedTags) {
        return RuntimeExitDependencies(endpoint).Any(updatedTags.Contains);
    }

    private static IEnumerable<object> TopologicalRuntimeExits(IEnumerable<OutboundConfig> outbounds,
        IEnumerable<EndpointConfig> endpoints, bool reverse = false) {
        var items = outbounds.Where(IsRuntimeExit).Cast<object>()
            .Concat(endpoints.Where(IsRuntimeExit))
            .ToDictionary(RuntimeExitTag, StringComparer.Ordinal);
        var result = new List<object>(items.Count);
        var visited = new HashSet<string>(StringComparer.Ordinal);

        void Visit(object item) {
            var tag = RuntimeExitTag(item);
            if (!visited.Add(tag)) return;
            foreach (var dependencyTag in RuntimeExitDependencies(item))
                if (items.TryGetValue(dependencyTag, out var dependency))
                    Visit(dependency);
            result.Add(item);
        }

        foreach (var item in items.Values.OrderBy(RuntimeExitTag, StringComparer.Ordinal)) Visit(item);
        if (reverse) result.Reverse();
        return result;
    }

    private static string RuntimeExitTag(object item) {
        return item switch {
            OutboundConfig outbound => outbound.Tag,
            EndpointConfig endpoint => endpoint.Tag,
            _ => throw new ArgumentOutOfRangeException(nameof(item))
        };
    }

    private static IEnumerable<string> RuntimeExitDependencies(object item) {
        switch (item) {
            case MasqueOutboundConfig { Detour: not null } masque:
                yield return masque.Detour;
                break;
            case WireGuardEndpointConfig { Detour: not null } wireGuard:
                yield return wireGuard.Detour;
                break;
            case UrlTestOutboundConfig urlTest:
                foreach (var tag in urlTest.Outbounds) yield return tag;
                break;
        }
    }

    private static string? FindInterface(string address) {
        return NetworkInterface.GetAllNetworkInterfaces()
            .FirstOrDefault(network => network.GetIPProperties().UnicastAddresses
                .Any(unicast => unicast.Address.ToString() == address))?.Name;
    }
}