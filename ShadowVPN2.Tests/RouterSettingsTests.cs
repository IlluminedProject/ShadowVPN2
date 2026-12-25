using System.Net;
using System.Text.Json;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ShadowVPN2.Contracts.Networking;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data;
using ShadowVPN2.Data.Protocols;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Exceptions;
using ShadowVPN2.Infrastructure.Configurations;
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
    public void Exit_name_is_optional() {
        var exit = new RouterExit { Target = new LocalDirectExitTarget() };
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                Exits = [exit]
            }
        };

        new RouterSettingsValidator().Validate(request).IsValid.Should().BeTrue();
    }

    [Fact]
    public void External_proxy_exit_target_validates_scope_and_ids() {
        var validator = new RouterSettingsValidator();
        var nodeA = Guid.NewGuid();
        var nodeB = Guid.NewGuid();
        var target = new ExternalProxyExitTarget { HasSecret = true };

        AssertExternalProxyTargetValid(validator, target);
        target.NodeScope = RouterRuleNodeScope.Include;
        target.NodeIds = [nodeA, nodeB];
        AssertExternalProxyTargetValid(validator, target);
        target.NodeScope = RouterRuleNodeScope.Exclude;
        AssertExternalProxyTargetValid(validator, target);

        target.HasSecret = false;
        AssertExternalProxyTargetInvalid(validator, target);
        target.HasSecret = true;
        target.NodeScope = RouterRuleNodeScope.All;
        target.NodeIds = [nodeA];
        AssertExternalProxyTargetInvalid(validator, target);
        target.NodeScope = RouterRuleNodeScope.Include;
        target.NodeIds = [];
        AssertExternalProxyTargetInvalid(validator, target);
        target.NodeIds = [nodeA, nodeA];
        AssertExternalProxyTargetInvalid(validator, target);
    }

    private static void AssertExternalProxyTargetValid(RouterSettingsValidator validator,
        ExternalProxyExitTarget target) {
        var result = validator.Validate(CreateExternalProxyRequest(target));
        result.IsValid.Should().BeTrue(string.Join("; ", result.Errors.Select(error => error.ErrorMessage)));
    }

    private static void AssertExternalProxyTargetInvalid(RouterSettingsValidator validator,
        ExternalProxyExitTarget target) {
        validator.Validate(CreateExternalProxyRequest(target)).IsValid.Should().BeFalse();
    }

    private static RouterSettingsRequest CreateExternalProxyRequest(ExternalProxyExitTarget target) {
        return new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                Exits = [new RouterExit { Name = "external", Target = target }]
            }
        };
    }

    [Fact]
    public void Router_exit_targets_round_trip_with_standard_type_discriminator() {
        var localWarp = new LocalWarpExitTarget {
            Protocols = [WarpScanProtocol.AmneziaWg, WarpScanProtocol.Masque],
            SelectionMode = WarpPoolSelectionMode.Hybrid
        };
        var router = new RouterConfiguration {
            Exits = [
                new RouterExit { Name = "proxy", Target = new ExternalProxyExitTarget { Protocol = "trojan" } },
                new RouterExit { Name = "direct", Target = new LocalDirectExitTarget { RoutingMark = 17 } },
                new RouterExit { Name = "local-warp", Target = localWarp }
            ]
        };
        var json = JsonSerializer.Serialize(router);
        var loaded = JsonSerializer.Deserialize<RouterConfiguration>(json)!;
        loaded.Exits[0].Target.Should().BeOfType<ExternalProxyExitTarget>().Which.Protocol.Should().Be("trojan");
        loaded.Exits[1].Target.Should().BeOfType<LocalDirectExitTarget>();
        loaded.Exits[2].Target.Should().BeOfType<LocalWarpExitTarget>().Which.Should().BeEquivalentTo(localWarp);
        json.Should().Contain("\"$type\":\"external-proxy\"").And.Contain("\"$type\":\"local-direct\"")
            .And.Contain("\"$type\":\"local-warp\"");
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

    [Theory]
    [InlineData("../outside")]
    [InlineData("sub/path")]
    [InlineData("..")]
    public void Validation_rejects_unsafe_custom_rule_set_tags(string tag) {
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                RuleSetSources =
                    [new RouterRuleSetSource { Name = "Test", TagName = tag, Url = "https://example.org/rules.srs" }]
            }
        };
        new RouterSettingsValidator().Validate(request).IsValid.Should().BeFalse();
    }

    [Fact]
    public void Validation_reports_null_custom_source_entries_without_throwing() {
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                RuleSetSources = [null!]
            }
        };
        var action = () => new RouterSettingsValidator().Validate(request);
        action.Should().NotThrow();
        request.Router.RuleSetSources = null!;
        action = () => new RouterSettingsValidator().Validate(request);
        action.Should().NotThrow();
    }

    [Fact]
    public void Validation_rejects_missing_route_target_bad_cidr_port_and_null_collection() {
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto {
                Enabled = true,
                Rules = [
                    new RouterRule {
                        Name = "rule", Enabled = true, TargetsText = "example.org\nruleset:missing-tag\n300.1.2.3/33",
                        DestinationPorts = [new RouterDestinationPortRange { From = 500, To = 100 }]
                    }
                ],
                DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Policy, TargetId = Guid.NewGuid() }
            }
        };
        var validator = new RouterSettingsValidator();
        var failures = validator.Validate(request);
        failures.IsValid.Should().BeFalse();
        failures.Errors.Should().Contain(failure => failure.ErrorMessage.Contains("Default route targets"));
        failures.Errors.Should().NotContain(failure => failure.ErrorMessage.Contains("missing-tag"));
        failures.Errors.Should()
            .Contain(failure => failure.ErrorMessage.Contains("Line 3: Invalid IP address or CIDR"));
        failures.Errors.Should().Contain(failure => failure.ErrorMessage.Contains("port ranges"));
        request.Router.Rules = null!;
        validator.Validate(request).IsValid.Should().BeFalse();
    }

    [Fact]
    public void Validation_checks_rule_node_scopes_and_node_default_routes() {
        var validator = new RouterSettingsValidator();
        var nodeId = Guid.NewGuid();
        var validRule = new RouterRule {
            Name = "scoped", Enabled = true, TargetsText = "example.org",
            NodeScope = RouterRuleNodeScope.Include, NodeIds = [nodeId]
        };
        var request = new RouterSettingsRequest { Router = new RouterSettingsDto { Rules = [validRule] } };
        validator.Validate(request).IsValid.Should().BeTrue();

        validRule.NodeScope = RouterRuleNodeScope.All;
        validRule.NodeIds = [nodeId];
        validator.Validate(request).IsValid.Should().BeFalse();
        validRule.NodeIds = [];
        validRule.NodeScope = RouterRuleNodeScope.Include;
        validator.Validate(request).IsValid.Should().BeFalse();
        validRule.NodeIds = [nodeId, nodeId];
        validator.Validate(request).IsValid.Should().BeFalse();
        validRule.NodeIds = [Guid.Empty];
        validator.Validate(request).IsValid.Should().BeFalse();
        validRule.NodeScope = (RouterRuleNodeScope)42;
        validRule.NodeIds = [];
        validator.Validate(request).IsValid.Should().BeFalse();

        validRule.NodeScope = RouterRuleNodeScope.All;
        request.Router.NodeDefaultRoutes = [
            new RouterNodeDefaultRoute {
                NodeId = nodeId, Route = new RouterRoute { Kind = RouterRouteKind.Local }
            }
        ];
        validator.Validate(request).IsValid.Should().BeTrue();
        request.Router.NodeDefaultRoutes.Add(new RouterNodeDefaultRoute {
            NodeId = nodeId, Route = new RouterRoute { Kind = RouterRouteKind.Block }
        });
        validator.Validate(request).IsValid.Should().BeFalse();
        request.Router.NodeDefaultRoutes = [
            new RouterNodeDefaultRoute {
                NodeId = Guid.Empty, Route = new RouterRoute { Kind = RouterRouteKind.Local }
            }
        ];
        validator.Validate(request).IsValid.Should().BeFalse();
        request.Router.NodeDefaultRoutes = [null!];
        validator.Validate(request).IsValid.Should().BeFalse();
        request.Router.NodeDefaultRoutes = null!;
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
        var localWarp = LocalWarpExitTarget.CreateDefault();
        localWarp.Protocols = [WarpScanProtocol.AmneziaWg, WarpScanProtocol.Masque];
        localWarp.BalanceMode = WarpLoadBalanceMode.RoundRobin;
        using (var session = store.OpenAsyncSession()) {
            await session.StoreAsync(new EntityGlobalConfiguration {
                Router = new RouterConfiguration {
                    Exits = [
                        new RouterExit {
                            Name = "proxy", Tags = ["eu"], AllowMeshFallback = false,
                            Target = new ExternalProxyExitTarget {
                                Protocol = "trojan", NodeScope = RouterRuleNodeScope.Include, NodeIds = [expectedNodeId]
                            }
                        },
                        new RouterExit {
                            Name = "direct",
                            Target = new LocalDirectExitTarget { Inet4BindAddress = "192.0.2.10", RoutingMark = 23 }
                        },
                        new RouterExit { Name = "local-warp", Target = localWarp }
                    ]
                }
            });
            await session.SaveChangesAsync();
        }

        using var readSession = store.OpenAsyncSession();
        var loaded =
            await readSession.LoadAsync<EntityGlobalConfiguration>(EntityGlobalConfiguration.ConfigurationDocumentId);
        var loadedProxy = loaded!.Router.Exits[0];
        loadedProxy.Target.Should().BeOfType<ExternalProxyExitTarget>().Which.NodeIds.Should().Equal(expectedNodeId);
        loadedProxy.Tags.Should().Equal("eu");
        loadedProxy.AllowMeshFallback.Should().BeFalse();
        loaded.Router.Exits[1].Target.Should().BeOfType<LocalDirectExitTarget>().Which.RoutingMark.Should().Be(23);
        var loadedWarp = loaded.Router.Exits[2].Target.Should().BeOfType<LocalWarpExitTarget>().Which;
        loadedWarp.SelectionMode.Should().Be(localWarp.SelectionMode);
        loadedWarp.BalanceMode.Should().Be(localWarp.BalanceMode);
        loadedWarp.Protocols.Should().Equal(localWarp.Protocols);
    }

    [RavenServerFact]
    public async Task Router_settings_round_trip_per_node_fields_in_raven_and_default_old_documents() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var store = await fixture.CreateStoreAsync();
        var nodeId = Guid.NewGuid();
        var route = new RouterRoute { Kind = RouterRouteKind.Local };
        using (var session = store.OpenAsyncSession()) {
            await session.StoreAsync(new EntityGlobalConfiguration {
                Router = new RouterConfiguration {
                    Rules = [
                        new RouterRule {
                            Name = "scoped", NodeScope = RouterRuleNodeScope.Exclude, NodeIds = [nodeId],
                            TargetsText = "example.org", Route = route
                        }
                    ],
                    NodeDefaultRoutes = [new RouterNodeDefaultRoute { NodeId = nodeId, Route = route }]
                }
            });
            await session.SaveChangesAsync();
        }

        using var readSession = store.OpenAsyncSession();
        var loaded =
            await readSession.LoadAsync<EntityGlobalConfiguration>(EntityGlobalConfiguration.ConfigurationDocumentId);
        loaded!.Router.Rules[0].NodeScope.Should().Be(RouterRuleNodeScope.Exclude);
        loaded.Router.Rules[0].NodeIds.Should().Equal(nodeId);
        loaded.Router.NodeDefaultRoutes.Should().ContainSingle().Which.NodeId.Should().Be(nodeId);
        loaded.Router.NodeDefaultRoutes[0].Route.Kind.Should().Be(RouterRouteKind.Local);

        var oldDocument = JsonSerializer.Deserialize<EntityGlobalConfiguration>("""
            {"Router":{"Rules":[{"Id":"00000000-0000-0000-0000-000000000001","Name":"old","Enabled":false,"Route":{"Kind":0}}]}}
            """)!;
        oldDocument.Router.Rules[0].NodeScope.Should().Be(RouterRuleNodeScope.All);
        oldDocument.Router.Rules[0].NodeIds.Should().BeEmpty();
        oldDocument.Router.NodeDefaultRoutes.Should().BeEmpty();
    }

    [RavenServerFact]
    public async Task Router_service_generates_credentials_once_and_never_returns_them() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var store = await fixture.CreateStoreAsync();
        var services = new ServiceCollection().AddSingleton(store).BuildServiceProvider();
        using var globalConfigurationService =
            new GlobalConfigurationService(services, NullLogger<GlobalConfigurationService>.Instance);
        var synchronizer = new RouterRuleSetSynchronizer(new RouterRuleSetStore(store), null!,
            NullLogger<RouterRuleSetSynchronizer>.Instance);

        var service =
            new RouterSettingsService(globalConfigurationService, new RouterSettingsValidator(), synchronizer);

        await service.UpdateAsync(new RouterSettingsRequest { Router = new RouterSettingsDto { Enabled = true } });
        var saved = await globalConfigurationService.GetAsync();
        saved.RouterSecrets.RelayUsername.Should().NotBeNullOrWhiteSpace();
        saved.RouterSecrets.RelayPassword.Should().NotBeNullOrWhiteSpace();
        var username = saved.RouterSecrets.RelayUsername;
        var password = saved.RouterSecrets.RelayPassword;
        var publicSettings = await service.GetAsync();
        JsonSerializer.Serialize(publicSettings).Should().NotContain("RelayUsername").And
            .NotContain("RelayPassword");
        await service.UpdateAsync(new RouterSettingsRequest
            { Router = new RouterSettingsDto { Enabled = true, RelayPort = 18081 } });
        saved = await globalConfigurationService.GetAsync();
        saved.RouterSecrets.RelayUsername.Should().Be(username);
        saved.RouterSecrets.RelayPassword.Should().Be(password);
    }

    [RavenServerFact]
    public async Task Router_save_preserves_masked_secret_and_replaces_explicit_outbound() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var store = await fixture.CreateStoreAsync();
        using var services = new ServiceCollection().AddSingleton(store).BuildServiceProvider();
        using var global = new GlobalConfigurationService(services, NullLogger<GlobalConfigurationService>.Instance);
        var router = new RouterSettingsService(global, new RouterSettingsValidator(), null!);
        var exit = new RouterExit {
            Target = new ExternalProxyExitTarget {
                NodeIds = null!,
                OutboundJson = """{"type":"socks","server":"proxy.example","server_port":1080,"password":"original"}"""
            }
        };
        await router.UpdateAsync(new RouterSettingsRequest { Router = new RouterSettingsDto { Exits = [exit] } });
        var masked = await router.GetAsync();
        var target = Assert.IsType<ExternalProxyExitTarget>(Assert.Single(masked.Exits).Target);
        Assert.Null(target.OutboundJson);
        Assert.True(target.HasSecret);
        Assert.Empty(target.NodeIds);
        target.OutboundJson = """{"type":"socks","server":"proxy.example","server_port":"1080"}""";
        var invalidType = await Assert.ThrowsAsync<AppException>(() =>
            router.UpdateAsync(new RouterSettingsRequest { Router = masked }));
        Assert.Equal(400, invalidType.StatusCode);
        target.OutboundJson = null;
        target.Endpoint = "client supplied";
        await router.UpdateAsync(new RouterSettingsRequest { Router = masked });
        var secret = await router.GetExternalProxySecretAsync(exit.Id, default);
        Assert.Equal("proxy.example:1080", secret.Endpoint);
        Assert.Contains("original", secret.OutboundJson);
        target.OutboundJson =
            """{"type":"socks","server":"replacement.example","server_port":1080,"password":"replacement"}""";
        await router.UpdateAsync(new RouterSettingsRequest { Router = masked });
        var revealed = await router.GetAsync(includeSecrets: true);
        Assert.Contains("replacement",
            Assert.IsType<ExternalProxyExitTarget>(Assert.Single(revealed.Exits).Target).OutboundJson);
        target.OutboundJson = null;
        masked.Exits[0].Id = Guid.NewGuid();
        var error = await Assert.ThrowsAsync<AppException>(() =>
            router.UpdateAsync(new RouterSettingsRequest { Router = masked }));
        Assert.Equal(400, error.StatusCode);
    }

    [RavenServerFact]
    public async Task Router_service_persists_changed_sources_and_rules_without_synchronizing() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var store = await fixture.CreateStoreAsync();
        using var services = new ServiceCollection().AddSingleton(store).BuildServiceProvider();
        using var globalConfigurationService =
            new GlobalConfigurationService(services, NullLogger<GlobalConfigurationService>.Instance);
        var service = new RouterSettingsService(globalConfigurationService, new RouterSettingsValidator(), null!);
        var source = new RouterRuleSetSource {
            Name = "External list", Kind = RouterRuleSetSourceKind.Url, Format = RouterRuleSetSourceFormat.SingBoxSrs,
            Url = "https://example.org/original.srs", TagName = "geo:external", Enabled = true
        };
        var rule = new RouterRule { Name = "Route external list", Enabled = true, TargetsText = "geo:external" };
        var request = new RouterSettingsRequest {
            Router = new RouterSettingsDto { Enabled = true, RuleSetSources = [source], Rules = [rule] }
        };
        await service.UpdateAsync(request);

        source.Url = "https://example.org/replacement.srs";
        source.TagName = "geo:replacement";
        rule.TargetsText = "# Revised rule\ngeo:replacement";
        await service.UpdateAsync(request);

        using var session = store.OpenAsyncSession();
        var saved =
            await session.LoadAsync<EntityGlobalConfiguration>(EntityGlobalConfiguration.ConfigurationDocumentId);
        Assert.NotNull(saved);
        var savedSource = Assert.Single(saved.Router.RuleSetSources);
        Assert.True(savedSource.Enabled);
        Assert.Equal(source.Id, savedSource.Id);
        Assert.Equal("https://example.org/replacement.srs", savedSource.Url);
        Assert.Equal("geo:replacement", savedSource.TagName);
        Assert.Equal("# Revised rule\ngeo:replacement", Assert.Single(saved.Router.Rules).TargetsText);
    }

    [RavenServerFact]
    public async Task Concurrent_global_update_preserves_the_saved_router_configuration() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var store = await fixture.CreateStoreAsync();
        using var services = new ServiceCollection().AddSingleton(store).BuildServiceProvider();
        using var global = new GlobalConfigurationService(services, NullLogger<GlobalConfigurationService>.Instance);
        var router = new RouterSettingsService(global, new RouterSettingsValidator(), null!);
        await global.UpdateAsync(config => config.PanelPath = "/original");

        var loaded = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var concurrent = global.UpdateAsync(async config => {
            loaded.TrySetResult();
            await release.Task.WaitAsync(TimeSpan.FromSeconds(10));
            config.PanelPath = "/updated";
        });
        await loaded.Task.WaitAsync(TimeSpan.FromSeconds(10));
        try {
            await router.UpdateAsync(new RouterSettingsRequest {
                Router = new RouterSettingsDto {
                    Enabled = true, RelayPort = 18081, RuleSetSources = [],
                    Rules = [new RouterRule { Enabled = true, Name = "Missing list", TargetsText = "ruleset:missing" }]
                }
            });
        }
        finally {
            release.SetResult();
            await concurrent;
        }

        var saved = await global.GetAsync();
        Assert.Equal("/updated", saved.PanelPath);
        Assert.Equal(18081, saved.Router.RelayPort);
        Assert.Equal("ruleset:missing", Assert.Single(saved.Router.Rules).TargetsText);
    }

    [RavenServerFact]
    public async Task Router_service_accepts_declarative_local_warp_exit_without_manual_account_references() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await fixture.CreateStoreAsync(timeout.Token);
        using var services = new ServiceCollection().AddSingleton(store).BuildServiceProvider();
        using var globalConfigurationService =
            new GlobalConfigurationService(services, NullLogger<GlobalConfigurationService>.Instance);
        var synchronizer = new RouterRuleSetSynchronizer(new RouterRuleSetStore(store), null!,
            NullLogger<RouterRuleSetSynchronizer>.Instance);
        var service =
            new RouterSettingsService(globalConfigurationService, new RouterSettingsValidator(), synchronizer);

        var nodeId = Guid.NewGuid();

        var target = LocalWarpExitTarget.CreateDefault();
        target.RegistrationNodeId = nodeId;
        await UpdateAsync(new RouterExit { Name = "Local WARP", Target = target });

        using var readSession = store.OpenAsyncSession();
        var saved = await readSession.LoadAsync<EntityGlobalConfiguration>(
            EntityGlobalConfiguration.ConfigurationDocumentId, timeout.Token);
        Assert.NotNull(saved);
        Assert.Collection(saved.Router.Exits,
            exit => Assert.IsType<LocalWarpExitTarget>(exit.Target).RegistrationNodeId.Should().Be(nodeId));

        Task UpdateAsync(params List<RouterExit> exits) {
            return service.UpdateAsync(new RouterSettingsRequest {
                Router = new RouterSettingsDto { Enabled = true, Exits = exits }
            }, timeout.Token);
        }
    }

    [Fact]
    public void Rule_set_http_handler_rejects_non_public_addresses() {
        foreach (var address in new[] {
                     "0.0.0.0", "127.0.0.1", "10.1.2.3", "172.20.0.1", "192.168.1.1", "169.254.1.1", "100.64.0.1",
                     "192.0.2.1", "198.51.100.1", "203.0.113.1", "::1", "fc00::1", "fe80::1", "2001:db8::1", "2002::1"
                 })
            RouterRuleSetHttpHandler.IsPublicAddress(IPAddress.Parse(address)).Should().BeFalse(address);

        RouterRuleSetHttpHandler.IsPublicAddress(IPAddress.Parse("1.1.1.1")).Should().BeTrue();
        RouterRuleSetHttpHandler.IsPublicAddress(IPAddress.Parse("2606:4700:4700::1111")).Should().BeTrue();
    }

    [RavenServerFact]
    public async Task Router_runtime_status_reads_remote_state_from_replicated_document() {
        await using var fixture = new RavenServerFixture();
        await fixture.InitializeAsync();
        using var store = await fixture.CreateStoreAsync();
        var localNodeId = Guid.NewGuid();
        var remoteNodeId = Guid.NewGuid();
        var exitId = Guid.NewGuid();
        using (var session = store.OpenAsyncSession()) {
            await session.StoreAsync(new EntityRouterRuntimeState {
                Id = RouterRuntimeService.GetStateId(remoteNodeId), NodeId = remoteNodeId,
                UpdatedAt = DateTimeOffset.UtcNow,
                Exits = [new RouterExitStatus { ExitId = exitId, Available = true, DelayMilliseconds = 17 }],
                Routes = [
                    new RouterRouteStatus
                        { RuleId = Guid.NewGuid(), SelectedOutbound = "router-exit", FallbackActive = false }
                ]
            });
            await session.SaveChangesAsync();
        }

        var runtime = new RouterRuntimeService(
            Options.Create(new LocalConfiguration { NodeId = localNodeId }),
            new RouterRuntimeClient(new SingBoxRuntimeEndpoint()), store,
            NullLogger<RouterRuntimeService>.Instance);

        var status = await runtime.GetStatusAsync(remoteNodeId);

        status.Should().NotBeNull();
        status!.NodeId.Should().Be(remoteNodeId);
        status.Exits.Should().ContainSingle().Which.ExitId.Should().Be(exitId);
        status.Exits[0].DelayMilliseconds.Should().Be(17);
        status.Routes.Should().ContainSingle().Which.SelectedOutbound.Should().Be("router-exit");
    }
}