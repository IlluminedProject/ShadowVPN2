using System.Text.Json;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ShadowVPN2.Contracts.Networking;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data;
using ShadowVPN2.Data.Protocols;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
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
        var loaded = JsonSerializer.Deserialize<RouterConfiguration>(json)!;
        loaded.Exits[0].Target.Should().BeOfType<NodeExitTarget>();
        loaded.Exits[1].Target.Should().BeOfType<LocalDirectExitTarget>();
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

    [Fact]
    public void Validation_rejects_missing_target_wrong_rule_set_source_bad_cidr_port_and_null_collection() {
        var geoIpSet = new RouterRuleSet
            { Name = "geo", Source = RouterRuleSetSource.GeoIpCatalog, CatalogName = "country" };
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                RuleSets = [geoIpSet],
                Rules = [
                    new RouterRule {
                        Name = "rule", Enabled = true, Domains = ["example.org"], GeoSiteRuleSetIds = [geoIpSet.Id],
                        DestinationCidrs = ["300.1.2.3/33"],
                        DestinationPorts = [new RouterDestinationPortRange { From = 500, To = 100 }]
                    }
                ],
                DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Exit, TargetId = Guid.NewGuid() }
            }
        };
        var validator = new RouterSettingsValidator();
        var failures = validator.Validate(request);
        failures.IsValid.Should().BeFalse();
        failures.Errors.Should().Contain(failure => failure.ErrorMessage.Contains("Default route targets"));
        failures.Errors.Should().Contain(failure => failure.ErrorMessage.Contains("Rule set references"));
        failures.Errors.Should().Contain(failure => failure.ErrorMessage.Contains("CIDRs"));
        failures.Errors.Should().Contain(failure => failure.ErrorMessage.Contains("port ranges"));
        request.Router.Rules = null!;
        validator.Validate(request).IsValid.Should().BeFalse();
    }

    [Fact]
    public void Validation_rejects_null_router_settings() {
        new RouterSettingsValidator().Validate(new RouterSettingsRequest { Router = null! }).IsValid.Should().BeFalse();
    }

    [RavenServerFact]
    public async Task Entity_global_configuration_round_trips_polymorphic_router_targets_in_raven() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var store = await fixture.CreateStoreAsync();
        var expectedNodeId = Guid.NewGuid();
        using (var session = store.OpenAsyncSession()) {
            await session.StoreAsync(new EntityGlobalConfiguration {
                Router = new RouterConfiguration {
                    Exits = [
                        new RouterExit { Name = "node", Target = new NodeExitTarget { NodeId = expectedNodeId } },
                        new RouterExit {
                            Name = "direct",
                            Target = new LocalDirectExitTarget { Inet4BindAddress = "192.0.2.10", RoutingMark = 23 }
                        }
                    ]
                }
            });
            await session.SaveChangesAsync();
        }

        using var readSession = store.OpenAsyncSession();
        var loaded =
            await readSession.LoadAsync<EntityGlobalConfiguration>(EntityGlobalConfiguration.ConfigurationDocumentId);
        loaded!.Router.Exits[0].Target.Should().BeOfType<NodeExitTarget>().Which.NodeId.Should().Be(expectedNodeId);
        loaded.Router.Exits[1].Target.Should().BeOfType<LocalDirectExitTarget>().Which.RoutingMark.Should().Be(23);
    }

    [RavenServerFact]
    public async Task Router_service_generates_credentials_once_and_never_returns_them() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var store = await fixture.CreateStoreAsync();
        var services = new ServiceCollection().AddSingleton(store).BuildServiceProvider();
        using var globalConfigurationService =
            new GlobalConfigurationService(services, NullLogger<GlobalConfigurationService>.Instance);
        var service = new RouterSettingsService(globalConfigurationService, new RouterSettingsValidator());
        await service.UpdateAsync(new RouterSettingsRequest { Router = new RouterSettingsDto { Enabled = true } });
        var saved = await globalConfigurationService.GetAsync();
        saved.RouterSecrets.RelayUsername.Should().NotBeNullOrWhiteSpace();
        saved.RouterSecrets.RelayPassword.Should().NotBeNullOrWhiteSpace();
        var username = saved.RouterSecrets.RelayUsername;
        var password = saved.RouterSecrets.RelayPassword;
        JsonSerializer.Serialize(await service.GetAsync()).Should().NotContain("RelayUsername").And
            .NotContain("RelayPassword");
        await service.UpdateAsync(new RouterSettingsRequest
            { Router = new RouterSettingsDto { Enabled = true, RelayPort = 18081 } });
        saved = await globalConfigurationService.GetAsync();
        saved.RouterSecrets.RelayUsername.Should().Be(username);
        saved.RouterSecrets.RelayPassword.Should().Be(password);
    }
}