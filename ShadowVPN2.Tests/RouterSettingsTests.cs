using System.Text.Json;
using AwesomeAssertions;
using Newtonsoft.Json.Linq;
using ShadowVPN2.Contracts.Networking;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Migrations;
using ShadowVPN2.Data.Protocols;
using ShadowVPN2.Entities;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class RouterSettingsTests {
    [Fact]
    public void Enabled_rule_requires_a_condition() {
        var request = new RouterSettingsRequest();
        request.Router.Rules.Add(new RouterRule { Name = "empty", Enabled = true });

        new RouterSettingsValidator().Validate(request).IsValid.Should().BeFalse();
    }

    [Fact]
    public void Router_exit_targets_round_trip_with_standard_type_discriminator() {
        var router = new RouterConfiguration {
            Exits = [
                new RouterExit { Name = "node", Target = new NodeExitTarget { NodeId = Guid.NewGuid() } },
                new RouterExit { Name = "direct", Target = new LocalDirectExitTarget { RoutingMark = 17 } }
            ]
        };
        var json = JsonSerializer.Serialize(router);

        var roundTrip = JsonSerializer.Deserialize<RouterConfiguration>(json)!;
        roundTrip.Exits[0].Target.Should().BeOfType<NodeExitTarget>();
        roundTrip.Exits[1].Target.Should().BeOfType<LocalDirectExitTarget>();
        json.Should().Contain("\"$type\":\"node\"");
    }

    [Fact]
    public void Relay_port_conflicts_with_tcp_listener_only_when_router_enabled() {
        var protocol = new NaiveProxyGlobalSettings { Id = Guid.NewGuid(), ListenPort = new PortBinding(18080) };
        protocol.GenerateSelfSignedCertificate();
        var config = new EntityGlobalConfiguration { Protocols = [protocol] };
        GlobalConfigurationValidator.Validate(config);
        config.Router.Enabled = true;
        Assert.Throws<ArgumentException>(() => GlobalConfigurationValidator.Validate(config));
    }

    [RavenServerFact]
    public async Task Migration_initializes_router_on_existing_configuration() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var store = await fixture.CreateStoreAsync();
        using (var session = store.OpenAsyncSession()) {
            await session.StoreAsync(JObject.Parse("{\"Id\":\"GlobalConfiguration\"}"),
                EntityGlobalConfiguration.ConfigurationDocumentId);
            await session.SaveChangesAsync();
        }

        using var migrationSession = store.OpenAsyncSession();
        await new RouterConfigurationMigration().ApplyAsync(migrationSession, CancellationToken.None);
        await migrationSession.SaveChangesAsync();
        using var verifySession = store.OpenAsyncSession();
        var migrated =
            await verifySession.LoadAsync<EntityGlobalConfiguration>(EntityGlobalConfiguration.ConfigurationDocumentId);
        migrated!.Router.Should().NotBeNull();
        migrated.Router.DefaultRoute.Kind.Should().Be(RouterRouteKind.Local);
    }
}