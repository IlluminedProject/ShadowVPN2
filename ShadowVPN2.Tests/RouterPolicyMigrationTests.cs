using Microsoft.Extensions.Logging.Abstractions;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using ShadowVPN2.Data.Migrations;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Entities;
using ShadowVPN2.Infrastructure.RavenDb.Migrations;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class RouterPolicyMigrationTests(RavenServerFixture server) : IClassFixture<RavenServerFixture> {
    [Fact]
    public void Converts_legacy_groups_exit_routes_and_node_exit_documents_to_new_schema() {
        var nodeId = Guid.NewGuid();
        var nodeExitId = Guid.NewGuid();
        var proxyExitId = Guid.NewGuid();
        var groupId = Guid.NewGuid();
        var config = JObject.Parse($$"""
                                     {
                                       "Router": {
                                         "Exits": [
                                           { "Id": "{{nodeExitId:D}}", "Target": { "$type": "ShadowVPN2.Contracts.Routing.NodeExitTarget, ShadowVPN2.Contracts", "NodeId": "{{nodeId:D}}" } },
                                           { "Id": "{{proxyExitId:D}}", "Target": { "$type": "ShadowVPN2.Contracts.Routing.ExternalProxyExitTarget, ShadowVPN2.Contracts", "Protocol": "vless" } }
                                         ],
                                         "Groups": [
                                           { "Id": "{{groupId:D}}", "Name": "Legacy group", "ExitIds": ["{{nodeExitId:D}}", "{{proxyExitId:D}}"], "ProbeIntervalSeconds": 15, "ProbeTimeoutMilliseconds": 3000 }
                                         ],
                                         "Rules": [
                                           { "Route": { "Kind": "Exit", "TargetId": "{{nodeExitId:D}}", "FailureAction": "Block", "BackupGroupId": "{{groupId:D}}" } }
                                         ],
                                         "NodeDefaultRoutes": [],
                                         "DefaultRoute": { "Kind": "Group", "TargetId": "{{groupId:D}}", "FailureAction": "BackupGroup", "BackupGroupId": "{{groupId:D}}" }
                                       }
                                     }
                                     """);
        RouterPolicyMigration.Transform(config);

        var router = Assert.IsType<JObject>(config["Router"]);
        Assert.Null(router["Groups"]);
        var migratedPolicy = Assert.Single(router["Policies"]!.Values<JObject>());
        Assert.Equal(groupId.ToString(), (string?)migratedPolicy["Id"]);
        Assert.Equal(15, (int?)migratedPolicy["ProbeIntervalSeconds"]);
        Assert.Equal(3000, (int?)migratedPolicy["ProbeTimeoutMs"]);
        var tiers = Assert.IsType<JArray>(migratedPolicy["Tiers"]);
        var tier = Assert.IsType<JObject>(tiers[0]);
        var include = Assert.IsType<JArray>(tier["Include"]);
        Assert.Equal($"node:{nodeId:D}", (string?)include[0]);
        Assert.Equal($"exit:{proxyExitId:D}", (string?)include[1]);
        Assert.Single(router["Exits"]!);
        var migratedRoute = Assert.IsType<JObject>(router["Rules"]![0]!["Route"]);
        Assert.Equal("Selector", (string?)migratedRoute["Kind"]);
        Assert.Equal($"node:{nodeId:D}", (string?)migratedRoute["TargetSelector"]);
        Assert.Null(migratedRoute["FailureAction"]);
        Assert.Equal("Policy", (string?)router["DefaultRoute"]!["Kind"]);
    }

    [Fact]
    public void Transition_reads_legacy_routes_without_changing_their_stored_representation() {
        var exitId = Guid.NewGuid();
        var backupGroupId = Guid.NewGuid();
        var document = JObject.Parse($$"""
            { "Router": {
                "Exits": [], "Groups": [{ "Id": "{{backupGroupId:D}}", "ExitIds": ["{{exitId:D}}"] }],
                "DefaultRoute": { "Kind": "Exit", "TargetId": "{{exitId:D}}", "FailureAction": "Local" },
                "Rules": [{ "Route": { "Kind": "Exit", "TargetId": "{{exitId:D}}", "FailureAction": "BackupGroup", "BackupGroupId": "{{backupGroupId:D}}" } }]
            } }
            """);
        var entity = document.ToObject<EntityGlobalConfiguration>()!;
        Assert.Equal(RouterRouteKind.Policy, entity.Router.DefaultRoute.Kind);
        var defaultPolicy = Assert.Single(entity.Router.Policies, policy => policy.Id == entity.Router.DefaultRoute.TargetId);
        Assert.Equal(RouterPolicyFallback.Local, defaultPolicy.Fallback);
        var backupRoute = Assert.Single(entity.Router.Rules).Route;
        var backupPolicy = Assert.Single(entity.Router.Policies, policy => policy.Id == backupRoute.TargetId);
        Assert.Equal(2, backupPolicy.Tiers.Count);
        Assert.Equal($"exit:{exitId:D}", Assert.Single(backupPolicy.Tiers[1].Include));

        entity.PanelPath = "/changed";
        var saved = JObject.Parse(JsonConvert.SerializeObject(entity));
        Assert.Equal("/changed", (string?)saved["PanelPath"]);
        Assert.True(JToken.DeepEquals(document["Router"], saved["Router"]));

        RouterPolicyMigration.Transform(document);
        var contracted = document.ToObject<EntityGlobalConfiguration>()!;
        Assert.Equal(entity.Router.DefaultRoute.TargetId, contracted.Router.DefaultRoute.TargetId);
        var contractedStorage = JObject.Parse(JsonConvert.SerializeObject(contracted));
        Assert.Null(contractedStorage["Router"]!["Groups"]);
        Assert.Equal(RouterRouteKind.Policy,
            contractedStorage.ToObject<EntityGlobalConfiguration>()!.Router.DefaultRoute.Kind);
    }

    [RavenServerFact]
    public async Task Migrated_document_loads_as_current_entity_before_application_startup() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await server.CreateStoreAsync(timeout.Token);
        var groupId = Guid.NewGuid();
        using (var session = store.OpenAsyncSession()) {
            await session.StoreAsync(JObject.Parse($$"""
                                                     { "Router": {
                                                       "Groups": [{ "Id": "{{groupId:D}}", "Name": "Old", "ExitIds": [] }],
                                                       "Exits": [], "Rules": [{ "Route": { "Kind": "Exit", "TargetId": "{{Guid.NewGuid():D}}" } }],
                                                       "DefaultRoute": { "Kind": "Block" }
                                                     } }
                                                     """), EntityGlobalConfiguration.ConfigurationDocumentId,
                timeout.Token);
            await session.SaveChangesAsync(timeout.Token);
        }

        var runner = new RavenMigrationRunner(store, [new RouterPolicyMigration()],
            new RavenMigrationLock(store, NullLogger<RavenMigrationLock>.Instance),
            NullLogger<RavenMigrationRunner>.Instance);
        await runner.RunAsync(5, timeout.Token);
        using (var transition = store.OpenAsyncSession()) {
            var stored = await transition.LoadAsync<JObject>(EntityGlobalConfiguration.ConfigurationDocumentId,
                timeout.Token);
            Assert.NotNull(stored["Router"]!["Groups"]);
        }

        await runner.RunAsync(int.MaxValue, timeout.Token);
        await runner.RunAsync(5, timeout.Token);

        using var verify = store.OpenAsyncSession();
        var entity = await verify.LoadAsync<EntityGlobalConfiguration>(
            EntityGlobalConfiguration.ConfigurationDocumentId,
            timeout.Token);
        Assert.NotNull(entity);
        Assert.Single(entity!.Router.Policies);
        Assert.Empty(entity.Router.Exits);
    }
}