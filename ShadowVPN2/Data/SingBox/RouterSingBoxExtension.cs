using System.Net.NetworkInformation;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Raven.Client.Documents;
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

    public async Task ConfigureAsync(SingBoxContext context, CancellationToken cancellationToken) {
        using var session = documentStore.OpenAsyncSession();
        var global =
            await session.LoadAsync<EntityGlobalConfiguration>(EntityGlobalConfiguration.ConfigurationDocumentId,
                cancellationToken)
            ?? new EntityGlobalConfiguration();
        var nodes = (await session.Advanced.LoadStartingWithAsync<EntityClusterNode>("EntityClusterNodes/",
            pageSize: int.MaxValue, token: cancellationToken)).ToList();
        var router = global.Router;
        if (router.Enabled) {
            var localNodeId = localConfiguration.Value.NodeId;
            var requiredRuleSets = router.Rules
                .Where(rule => rule.Enabled && RouterRouteCompiler.IsRuleApplicable(rule, localNodeId))
                .SelectMany(rule => rule.GeoIpRuleSetIds.Concat(rule.GeoSiteRuleSetIds).Concat(rule.CustomRuleSetIds))
                .Distinct();
            await ruleSetSynchronizer.SynchronizeAsync(router.RuleSets, RuleSetDirectory, requiredRuleSets,
                cancellationToken: cancellationToken);
        }

        var localWarpState = warpPoolService.State;
        var warpAccountIds = localWarpState?.AccountIds ?? [];
        var warpAccounts = await warpAccountService.LoadAsync(warpAccountIds, cancellationToken);
        compilation = compiler.Compile(router, localConfiguration.Value.NodeId, nodes, warpAccounts, localWarpState,
            global.RouterSecrets.RelayUsername, global.RouterSecrets.RelayPassword, runtimeEndpoint.ProbePort,
            runtimeEndpoint.Secret, FindInterface, RuleSetDirectory);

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
        context.Config.Endpoints.AddRange(compilation.Endpoints);
        context.Config.Outbounds.AddRange(compilation.Outbounds);
        context.Config.Route ??= new SingBoxRouteConfig();
        context.Config.Route.Rules.Clear();
        context.Config.Route.Rules.AddRange(compilation.Rules.TakeWhile(rule => rule.Action != "sniff"));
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
        return !JsonEqual(appliedCompilation.Selectors, compilation.Selectors) ||
               !JsonEqual(appliedCompilation.SelectorDefinitions, compilation.SelectorDefinitions) ||
               !JsonEqual(appliedCompilation.Rules, compilation.Rules) ||
               !JsonEqual(appliedCompilation.Outbounds, compilation.Outbounds) ||
               !JsonEqual(appliedCompilation.Endpoints, compilation.Endpoints) ||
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
        var payloads = await ReadRuleSetPayloadsAsync(compiled, ct);
        foreach (var ruleSet in compiled.RuleSets)
            await runtimeClient.PutRuleSetAsync(ruleSet.Tag, ruleSet.Format, payloads[ruleSet.Tag], ct);
        if (compiled.Selectors.Count > 0)
            await runtimeClient.PutSelectorsAsync(compiled.Selectors, ct);
        await runtimeClient.PutRouteAsync(compiled.Rules, compiled.Final ?? RouterRouteCompiler.BlockTag, ct);
        await runtimeService.RestoreSelectionsAsync(compiled, router, topologyJson, ct);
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
        var previousSelectors = appliedCompilation?.Selectors.ToDictionary(item => item.Tag) ??
                                new Dictionary<string, SelectorOutboundConfig>();
        var nextSelectors = compilation.Selectors.ToDictionary(item => item.Tag);
        var addedOrChangedRuleSets = compilation.RuleSets.Where(set =>
            !appliedRuleSetPayloads.TryGetValue(set.Tag, out var payload) ||
            !payload.AsSpan().SequenceEqual(nextPayloads[set.Tag]) ||
            !appliedRuleSetFormats.TryGetValue(set.Tag, out var format) || format != set.Format).ToList();
        foreach (var ruleSet in addedOrChangedRuleSets)
            await runtimeClient.PutRuleSetAsync(ruleSet.Tag, ruleSet.Format, nextPayloads[ruleSet.Tag], ct);
        var changedSelectors = compilation.Selectors.Where(selector =>
            !previousSelectors.TryGetValue(selector.Tag, out var previous) || !JsonEqual(previous, selector)).ToList();
        if (changedSelectors.Count > 0) await runtimeClient.PutSelectorsAsync(changedSelectors, ct);
        await runtimeClient.PutRouteAsync(compilation.Rules, compilation.Final ?? RouterRouteCompiler.BlockTag, ct);
        foreach (var selector in previousSelectors.Keys.Except(nextSelectors.Keys))
            await runtimeClient.DeleteSelectorAsync(selector, ct);
        var nextRuleSetTags = compilation.RuleSets.Select(set => set.Tag).ToHashSet();
        foreach (var tag in appliedRuleSetPayloads.Keys.Except(nextRuleSetTags))
            await runtimeClient.DeleteRuleSetAsync(tag, ct);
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

    private static string? FindInterface(string address) {
        return NetworkInterface.GetAllNetworkInterfaces()
            .FirstOrDefault(network => network.GetIPProperties().UnicastAddresses
                .Any(unicast => unicast.Address.ToString() == address))?.Name;
    }
}