using System.Net.NetworkInformation;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Raven.Client.Documents;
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
    RouterRuleSetSynchronizer ruleSetSynchronizer) : ISingBoxExtension {
    public const string RuleSetDirectory = "/data/router/rulesets";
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

        compilation = compiler.Compile(router, localConfiguration.Value.NodeId, nodes,
            global.RouterSecrets.RelayUsername, global.RouterSecrets.RelayPassword, runtimeEndpoint.ProbePort,
            runtimeEndpoint.Secret, FindInterface, RuleSetDirectory);

        pendingRouter = router.Enabled ? router : null;
        if (!router.Enabled) {
            context.Config.Experimental ??= new SingBoxExperimentalConfig();
            context.Config.Experimental.ClashApi ??= new SingBoxClashApiConfig {
                ExternalController = runtimeEndpoint.Address, Secret = runtimeEndpoint.Secret
            };
            return;
        }

        context.Config.Inbounds.AddRange(compilation.Inbounds);
        context.Config.Outbounds.AddRange(compilation.Outbounds);
        context.Config.Route ??= new SingBoxRouteConfig();
        context.Config.Route.Rules.InsertRange(0, compilation.Rules);
        context.Config.Route.RuleSet.AddRange(compilation.RuleSets ?? []);
        context.Config.Route.Final = compilation.Final;
        context.Config.Experimental ??= new SingBoxExperimentalConfig();
        context.Config.Experimental.ClashApi = new SingBoxClashApiConfig {
            ExternalController = runtimeEndpoint.Address, Secret = runtimeEndpoint.Secret
        };
        lastConfigJson = JsonSerializer.Serialize(nodes.Select(node => new { node.NodeId, node.AwgMeshIp }));
    }

    public Task ApplyAsync(SingBoxContext context, CancellationToken cancellationToken) {
        if (pendingRouter != null && compilation != null)
            runtimeService.SetConfiguration(compilation, pendingRouter, lastConfigJson ?? string.Empty);
        else runtimeService.Disable();
        return Task.CompletedTask;
    }

    public ValueTask DisposeAsync() {
        return ValueTask.CompletedTask;
    }

    private static string? FindInterface(string address) {
        return NetworkInterface.GetAllNetworkInterfaces()
            .FirstOrDefault(network => network.GetIPProperties().UnicastAddresses
                .Any(unicast => unicast.Address.ToString() == address))?.Name;
    }
}