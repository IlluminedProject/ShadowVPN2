using Newtonsoft.Json.Linq;
using Raven.Client.Documents.Session;
using ShadowVPN2.Data.Migrations;
using ShadowVPN2.Entities;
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

        using (var session =
               store.OpenAsyncSession(new SessionOptions { TransactionMode = TransactionMode.ClusterWide })) {
            await new RouterPolicyMigration().ApplyAsync(session, timeout.Token);
            await session.SaveChangesAsync(timeout.Token);
        }

        using var verify = store.OpenAsyncSession();
        var entity = await verify.LoadAsync<EntityGlobalConfiguration>(
            EntityGlobalConfiguration.ConfigurationDocumentId,
            timeout.Token);
        Assert.NotNull(entity);
        Assert.Single(entity!.Router.Policies);
        Assert.Empty(entity.Router.Exits);
    }
}