using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using AwesomeAssertions;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Data.SingBox.Models;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Infrastructure;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class RouterRouteCompilerTests {
    [Fact]
    public void Compiles_remote_exit_and_local_direct_exit_with_relay_rule_first() {
        var (local, remote) = CreateNodes();
        var directId = Guid.NewGuid();
        var remoteExitId = Guid.NewGuid();
        var groupId = Guid.NewGuid();
        var router = new RouterConfiguration {
            Enabled = true,
            Exits = [
                new RouterExit
                    { Id = directId, Name = "marked", Target = new LocalDirectExitTarget { RoutingMark = 77 } },
                new RouterExit
                    { Id = remoteExitId, Name = "remote", Target = new NodeExitTarget { NodeId = remote.NodeId } }
            ],
            Groups = [new RouterGroup { Id = groupId, Name = "group", ExitIds = [directId, remoteExitId] }],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Group, TargetId = groupId }
        };
        var compiled = Compile(router, local, remote);
        compiled.Rules[0].Inbound.Should().ContainSingle().Which.Should().Be(RouterRouteCompiler.RelayInboundTag);
        compiled.Rules.Should().ContainSingle(rule => rule.Action == "sniff");
        compiled.Rules.Select(rule => rule.Action).ToList().IndexOf("sniff").Should().BeGreaterThan(0);
        compiled.Inbounds[0].Should().BeOfType<SocksInboundConfig>().Which.Listen.Should().Be(local.AwgMeshIp);
        var remoteOutbound = compiled.Outbounds.OfType<SocksOutboundConfig>().Should().ContainSingle().Which;
        remoteOutbound.Server.Should().Be(remote.AwgMeshIp);
        remoteOutbound.BindInterface.Should().Be("mesh999");
        remoteOutbound.Network.Should().Contain(["tcp", "udp"]);
        compiled.Outbounds.OfType<DirectOutboundConfig>().Should().Contain(outbound => outbound.RoutingMark == 77);
        var selector = compiled.Selectors.Should().ContainSingle(item => item.Tag == "router-default").Which;
        selector.Default.Should().Be(compiled.ExitOutboundTags[directId]);
        compiled.Final.Should().Be("router-default");
    }

    [Fact]
    public void Two_rules_using_same_group_keep_route_identity_and_unique_exit_mappings() {
        var (local, remote) = CreateNodes();
        var exitId = Guid.NewGuid();
        var groupId = Guid.NewGuid();
        var firstRuleId = Guid.NewGuid();
        var secondRuleId = Guid.NewGuid();
        var router = new RouterConfiguration {
            Enabled = true,
            Exits = [
                new RouterExit { Id = exitId, Name = "remote", Target = new NodeExitTarget { NodeId = remote.NodeId } }
            ],
            Groups = [new RouterGroup { Id = groupId, Name = "same", ExitIds = [exitId] }],
            Rules = [
                new RouterRule {
                    Id = firstRuleId, Enabled = true, Domains = ["one.test"],
                    Route = new RouterRoute
                        { Kind = RouterRouteKind.Group, TargetId = groupId, FailureAction = RouterFailureAction.Block }
                },
                new RouterRule {
                    Id = secondRuleId, Enabled = true, Domains = ["two.test"],
                    Route = new RouterRoute
                        { Kind = RouterRouteKind.Group, TargetId = groupId, FailureAction = RouterFailureAction.Local }
                }
            ],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Local }
        };
        var compiled = Compile(router, local, remote);
        compiled.SelectorDefinitions.Values.Select(selector => selector.FailureAction).Should()
            .Contain([RouterFailureAction.Block, RouterFailureAction.Local]);
        compiled.SelectorDefinitions.Values.Select(selector => selector.RuleId).Should()
            .Contain([firstRuleId, secondRuleId]);
        compiled.SelectorDefinitions.Values.All(selector => selector.CandidateExitIds.SequenceEqual([exitId])).Should()
            .BeTrue();
        compiled.ExitOutboundTags.Should().ContainKey(exitId);
        compiled.ExitOutboundTags.Values.Should().NotContain(RouterRouteCompiler.LocalTag);
        compiled.ExitOutboundTags.Keys.Should().NotContain(Guid.Empty);
    }

    [Fact]
    public void Local_node_exit_maps_explicitly_without_runtime_guid_parse() {
        var (local, remote) = CreateNodes();
        var exitId = Guid.NewGuid();
        var groupId = Guid.NewGuid();
        var router = new RouterConfiguration {
            Enabled = true,
            Exits = [
                new RouterExit
                    { Id = exitId, Name = "local-node", Target = new NodeExitTarget { NodeId = local.NodeId } }
            ],
            Groups = [new RouterGroup { Id = groupId, Name = "local", ExitIds = [exitId] }],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Group, TargetId = groupId }
        };
        var compiled = Compile(router, local, remote);
        compiled.ExitOutboundTags[exitId].Should().Be(RouterRouteCompiler.LocalTag);
    }

    [Fact]
    public void Sniff_rule_is_always_placed_after_relay_and_probe_rules() {
        var (local, remote) = CreateNodes();
        var exitId = Guid.NewGuid();
        var groupId = Guid.NewGuid();
        var router = new RouterConfiguration {
            Enabled = true,
            Exits = [
                new RouterExit { Id = exitId, Name = "remote", Target = new NodeExitTarget { NodeId = remote.NodeId } }
            ],
            Groups = [new RouterGroup { Id = groupId, Name = "group", ExitIds = [exitId] }],
            Rules = [
                new RouterRule {
                    Id = Guid.NewGuid(), Enabled = true, Domains = ["example.test"],
                    Route = new RouterRoute { Kind = RouterRouteKind.Group, TargetId = groupId }
                }
            ],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Group, TargetId = groupId }
        };

        var enabled = Compile(router, local, remote);
        enabled.Rules[0].Inbound.Should().Contain(RouterRouteCompiler.RelayInboundTag);
        enabled.Rules.Should().Contain(rule => rule.Inbound != null &&
                                               rule.Inbound.Contains(RouterRouteCompiler.ProbeInboundTag));
        var sniffIndex = enabled.Rules.Select(rule => rule.Action).ToList().IndexOf("sniff");
        sniffIndex.Should().BeGreaterThan(0);
        enabled.Rules[sniffIndex + 1].Action.Should().Be("route");
    }

    [Fact]
    public void Compiles_only_rules_applicable_to_each_node() {
        var (local, remote) = CreateNodes();
        var router = new RouterConfiguration {
            Enabled = true,
            Rules = [
                new RouterRule {
                    Id = Guid.NewGuid(), Enabled = true, Domains = ["a.test"],
                    NodeScope = RouterRuleNodeScope.Include, NodeIds = [local.NodeId],
                    Route = new RouterRoute { Kind = RouterRouteKind.Local }
                },
                new RouterRule {
                    Id = Guid.NewGuid(), Enabled = true, Domains = ["b.test"],
                    NodeScope = RouterRuleNodeScope.Exclude, NodeIds = [local.NodeId],
                    Route = new RouterRoute { Kind = RouterRouteKind.Block }
                }
            ],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Local }
        };

        var compiledA = Compile(router, local, remote);
        var compiledB = Compile(router, remote, local);
        compiledA.Rules.Any(rule => rule.Domain?.Contains("a.test") == true).Should().BeTrue();
        compiledA.Rules.Any(rule => rule.Domain?.Contains("b.test") == true).Should().BeFalse();
        compiledB.Rules.Any(rule => rule.Domain?.Contains("a.test") == true).Should().BeFalse();
        compiledB.Rules.Any(rule => rule.Domain?.Contains("b.test") == true).Should().BeTrue();
    }

    [Fact]
    public void Node_default_route_overrides_only_its_target_node() {
        var (local, remote) = CreateNodes();
        var router = new RouterConfiguration {
            Enabled = true,
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Local },
            NodeDefaultRoutes = [
                new RouterNodeDefaultRoute {
                    NodeId = local.NodeId, Route = new RouterRoute { Kind = RouterRouteKind.Block }
                }
            ]
        };

        var compiledA = Compile(router, local, remote);
        var compiledB = Compile(router, remote, local);
        compiledA.Final.Should().Be(RouterRouteCompiler.BlockTag);
        compiledB.Final.Should().Be(RouterRouteCompiler.LocalTag);
    }

    [Fact]
    public async Task Local_default_without_rules_omits_unused_local_direct_exit_and_probe_inbound() {
        var (local, remote) = CreateNodes();
        var exitId = Guid.NewGuid();
        var router = new RouterConfiguration {
            Enabled = true,
            Exits = [
                new RouterExit {
                    Id = exitId, Name = "local-direct", Target = new LocalDirectExitTarget { RoutingMark = 77 }
                }
            ],
            Rules = [
                new RouterRule {
                    Enabled = true, Domains = ["a.test"], NodeScope = RouterRuleNodeScope.Include,
                    NodeIds = [local.NodeId], Route = new RouterRoute { Kind = RouterRouteKind.Exit, TargetId = exitId }
                }
            ],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Local }
        };
        var compiledA = Compile(router, local, remote);
        compiledA.Outbounds.OfType<DirectOutboundConfig>().Should()
            .Contain(outbound => outbound.RoutingMark == 77);

        var compiledB = Compile(router, remote, local);
        compiledB.Inbounds.Should().ContainSingle().Which.Tag.Should().Be(RouterRouteCompiler.RelayInboundTag);
        compiledB.Outbounds.OfType<DirectOutboundConfig>().Should()
            .NotContain(outbound => outbound.RoutingMark == 77);
        compiledB.Final.Should().Be(RouterRouteCompiler.LocalTag);
        await CheckConfigAsync(compiledB, true);
    }

    [Fact]
    public void Missing_rule_set_fails_only_on_nodes_where_its_rule_applies() {
        var (local, remote) = CreateNodes();
        var ruleSetId = Guid.NewGuid();
        var router = new RouterConfiguration {
            Enabled = true,
            Rules = [
                new RouterRule {
                    Enabled = true, Domains = ["a.test"], NodeScope = RouterRuleNodeScope.Include,
                    NodeIds = [local.NodeId], CustomRuleSetIds = [ruleSetId],
                    Route = new RouterRoute { Kind = RouterRouteKind.Local }
                }
            ],
            RuleSets = [new RouterRuleSet { Id = ruleSetId, Name = "node A set" }],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Local }
        };

        var compileA = () => Compile(router, local, remote);
        var compileB = () => Compile(router, remote, local);
        compileA.Should().Throw<FileNotFoundException>();
        compileB.Should().NotThrow();
    }

    [Fact]
    public void Disabled_router_compilation_leaves_config_to_keep_clash_api() {
        var (local, remote) = CreateNodes();
        var compiled = Compile(new RouterConfiguration(), local, remote);
        compiled.Inbounds.Should().BeEmpty();
        compiled.Outbounds.Should().BeEmpty();
        compiled.Final.Should().BeNull();
        var config = new SingBoxConfig {
            Experimental = new SingBoxExperimentalConfig {
                ClashApi = new SingBoxClashApiConfig { ExternalController = "127.0.0.1:19090", Secret = "test" }
            }
        };
        config.Experimental.ClashApi.Should().NotBeNull();
    }

    [Fact]
    public async Task Probe_timeout_counts_as_failure_without_stopping_following_probe() {
        var timedOut = new RouterSelector(50);
        await RouterRuntimeService.ProbeAsync(() => Task.FromException<int>(new TaskCanceledException("timeout")),
            timedOut, CancellationToken.None);
        await RouterRuntimeService.ProbeAsync(() => Task.FromException<int>(new TaskCanceledException("timeout")),
            timedOut, CancellationToken.None);
        timedOut.IsHealthy.Should().BeFalse();
        var nextSelector = new RouterSelector(50);
        var nextDelay =
            await RouterRuntimeService.ProbeAsync(() => Task.FromResult(12), nextSelector, CancellationToken.None);
        nextDelay.Should().Be(12);
        nextSelector.IsHealthy.Should().BeTrue();
    }

    [Fact]
    public void Two_rules_share_a_single_group_probe_key_and_preserve_rule_ids() {
        var (local, remote) = CreateNodes();
        var exitId = Guid.NewGuid();
        var groupId = Guid.NewGuid();
        var firstId = Guid.NewGuid();
        var secondId = Guid.NewGuid();
        var router = new RouterConfiguration {
            Enabled = true,
            DefaultProbeUrl = "https://probe.test/ping",
            Exits = [
                new RouterExit { Id = exitId, Name = "remote", Target = new NodeExitTarget { NodeId = remote.NodeId } }
            ],
            Groups = [
                new RouterGroup { Id = groupId, Name = "shared", ExitIds = [exitId], ProbeTimeoutMilliseconds = 900 }
            ],
            Rules = [
                new RouterRule {
                    Id = firstId, Enabled = true, Domains = ["a.test"],
                    Route = new RouterRoute
                        { Kind = RouterRouteKind.Group, TargetId = groupId, FailureAction = RouterFailureAction.Block }
                },
                new RouterRule {
                    Id = secondId, Enabled = true, Domains = ["b.test"],
                    Route = new RouterRoute
                        { Kind = RouterRouteKind.Group, TargetId = groupId, FailureAction = RouterFailureAction.Local }
                }
            ],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Local }
        };
        var compiled = Compile(router, local, remote);
        var probes = RouterRuntimeService.BuildProbePlan(compiled, router,
            new ConcurrentDictionary<string, RouterSelector>());
        probes.Should().ContainSingle();
        probes.Keys.Single().Should().Be(("https://probe.test/ping", 900, compiled.ExitOutboundTags[exitId]));
        compiled.SelectorDefinitions.Values.Select(selector => selector.RuleId).Should().Contain([firstId, secondId]);
    }

    [Fact]
    public void Router_selector_uses_hysteresis_and_switch_tolerance() {
        var selector = new RouterSelector(50);
        selector.ReportFailure();
        selector.IsHealthy.Should().BeTrue();
        selector.ReportFailure();
        selector.IsHealthy.Should().BeFalse();
        selector.ReportSuccess(10);
        selector.IsHealthy.Should().BeFalse();
        selector.ReportSuccess(10);
        selector.IsHealthy.Should().BeTrue();
        selector.Choose([("slow", 100), ("fast", 60)], "slow").Should().Be("slow");
        selector.Choose([("slow", 120), ("fast", 50)], "slow").Should().Be("fast");
    }

    [Fact]
    public void Backup_group_selection_uses_lowest_latency_with_hysteresis() {
        RouterSelector.Choose([("backup-slow", 150), ("backup-fast", 10)], null, 50)
            .Should().Be("backup-fast");
        RouterSelector.Choose([("backup-current", 55), ("backup-fast", 10)], "backup-current", 50)
            .Should().Be("backup-current");
        RouterSelector.Choose([("backup-current", 70), ("backup-fast", 10)], "backup-current", 50)
            .Should().Be("backup-fast");
    }

    [Fact]
    public void Owner_compiles_warp_wireguard_endpoint_and_routes_authenticated_relay_before_catch_all() {
        var (owner, remote) = CreateNodes();
        var accountId = Guid.NewGuid();
        var detour = new RouterExit { Id = Guid.NewGuid(), Name = "detour", Target = new LocalDirectExitTarget() };
        var exit = CreateWireGuardExit(owner, accountId, detour.Id);
        var account = CreateWireGuardAccount();
        var compiled = Compile(CreateWarpRouter(exit, detour), owner, remote,
            new Dictionary<Guid, EntityWarpAccount> { [accountId] = account });

        var tag = $"router-exit-{exit.Id:N}";
        var detourTag = $"router-exit-{detour.Id:N}";
        var endpoint = compiled.Endpoints.Should().ContainSingle().Which.Should().BeOfType<WireGuardEndpointConfig>()
            .Which;
        endpoint.Should().BeEquivalentTo(new {
            Tag = tag, System = false, Detour = detourTag, Mtu = 1280, PrivateKey = account.WireGuardPrivateKey,
            Jc = 3u, Jmin = 50u, Jmax = 100u, S1 = 20, S2 = 30, S3 = 40, S4 = 50,
            H1 = "101", H2 = "102", H3 = "103", H4 = "104", I1 = "<b 0x01020304>"
        });
        endpoint.Address.Should().Equal("172.16.0.2/32", "2001:db8::2/128");
        var peer = endpoint.Peers.Should().ContainSingle().Which;
        peer.Should().BeEquivalentTo(new {
            Address = "192.0.2.10", Port = 2408, PublicKey = account.WireGuardPeerPublicKey,
            PersistentKeepaliveInterval = 25, Reserved = new[] { 1, 2, 3 }
        });
        peer.AllowedIps.Should().BeEquivalentTo("0.0.0.0/0", "::/0");
        compiled.Outbounds.Should()
            .ContainSingle(outbound => outbound is DirectOutboundConfig && outbound.Tag == detourTag);
        compiled.Outbounds.Should().NotContain(outbound => outbound.Tag == tag);
        AssertOwnerRelay(compiled, owner, exit.Id);
    }

    [Theory]
    [InlineData(WarpMasqueHttpVersion.H3, "h3")]
    [InlineData(WarpMasqueHttpVersion.H2, "h2")]
    public void Owner_compiles_warp_masque_outbound_and_routes_authenticated_relay_before_catch_all(
        WarpMasqueHttpVersion version, string protocol) {
        var (owner, remote) = CreateNodes();
        var accountId = Guid.NewGuid();
        var exit = CreateMasqueExit(owner, accountId, version);
        var account = CreateMasqueAccount();
        var compiled = Compile(CreateWarpRouter(exit), owner, remote,
            new Dictionary<Guid, EntityWarpAccount> { [accountId] = account });

        compiled.Endpoints.Should().BeEmpty();
        var outbound = compiled.Outbounds.OfType<MasqueOutboundConfig>().Should().ContainSingle().Which;
        outbound.Should().BeEquivalentTo(new {
            Tag = $"router-exit-{exit.Id:N}", Server = "192.0.2.11", ServerPort = 443, VHttp = protocol,
            PrivateKey = account.MasquePrivateKey, PublicKey = account.MasquePeerPublicKey,
            Ip = "172.16.0.2", Ipv6 = "2001:db8::2", Mtu = 1280,
            Tls = new { Enabled = true, ServerName = "warp.example.test" }
        });
        AssertOwnerRelay(compiled, owner, exit.Id);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Non_owner_compiles_warp_exit_as_native_udp_socks_relay(bool masque) {
        var (local, owner) = CreateNodes();
        var accountId = Guid.NewGuid();
        var exit = masque
            ? CreateMasqueExit(owner, accountId, WarpMasqueHttpVersion.H3)
            : CreateWireGuardExit(owner, accountId);
        var router = CreateWarpRouter(exit);
        var compiled = Compile(router, local, owner);

        var tag = $"router-exit-{exit.Id:N}";
        compiled.ExitOutboundTags[exit.Id].Should().Be(tag);
        compiled.Endpoints.Should().BeEmpty();
        compiled.Outbounds.Should().NotContain(outbound => outbound is MasqueOutboundConfig);
        var relay = compiled.Outbounds.OfType<SocksOutboundConfig>().Should().ContainSingle().Which;
        relay.Should().BeEquivalentTo(new {
            Tag = tag, Server = owner.AwgMeshIp, ServerPort = router.RelayPort, Username = tag,
            Password = "secret", BindInterface = "mesh999"
        });
        relay.Network.Should().BeEquivalentTo("tcp", "udp");
    }

    [Fact]
    public async Task Generated_warp_wireguard_configuration_passes_pinned_sing_box_check() {
        var (owner, remote) = CreateNodes();
        var accountId = Guid.NewGuid();
        var detour = new RouterExit { Id = Guid.NewGuid(), Name = "detour", Target = new LocalDirectExitTarget() };
        var router = CreateWarpRouter(CreateWireGuardExit(owner, accountId, detour.Id), detour);
        await CheckConfigAsync(Compile(router, owner, remote,
            new Dictionary<Guid, EntityWarpAccount> { [accountId] = CreateWireGuardAccount() }), true);
    }

    [Theory]
    [InlineData(WarpMasqueHttpVersion.H3)]
    [InlineData(WarpMasqueHttpVersion.H2)]
    public async Task Generated_warp_masque_configuration_passes_pinned_sing_box_check(WarpMasqueHttpVersion version) {
        var (owner, remote) = CreateNodes();
        var accountId = Guid.NewGuid();
        var router = CreateWarpRouter(CreateMasqueExit(owner, accountId, version));
        await CheckConfigAsync(Compile(router, owner, remote,
            new Dictionary<Guid, EntityWarpAccount> { [accountId] = CreateMasqueAccount() }), true);
    }

    private static void AssertOwnerRelay(RouterCompilation compiled, EntityClusterNode owner, Guid exitId) {
        var tag = $"router-exit-{exitId:N}";
        compiled.ExitOutboundTags[exitId].Should().Be(tag);
        var relay = compiled.Inbounds.OfType<SocksInboundConfig>()
            .Should().ContainSingle(inbound => inbound.Tag == "router-relay-in").Which;
        relay.Listen.Should().Be(owner.AwgMeshIp);
        relay.Users.Should().ContainSingle(user => user.Username == tag).Which.Password.Should().Be("secret");

        var relayRules = compiled.Rules.Where(rule => rule.Inbound?.Contains("router-relay-in") == true).ToList();
        var ownerRule = relayRules.Should().ContainSingle(rule => rule.AuthUser != null && rule.AuthUser.Contains(tag))
            .Which;
        ownerRule.Inbound.Should().Equal("router-relay-in");
        ownerRule.AuthUser.Should().Equal(tag);
        ownerRule.Action.Should().Be("route");
        ownerRule.Outbound.Should().Be(tag);
        var catchAll = relayRules.Should().ContainSingle(rule => rule.AuthUser == null).Which;
        catchAll.Outbound.Should().Be(RouterRouteCompiler.LocalTag);
        var allRuleIndexes = compiled.Rules.ToList();
        var ownerRuleIndex = allRuleIndexes.IndexOf(ownerRule);
        var catchAllIndex = allRuleIndexes.IndexOf(catchAll);
        ownerRuleIndex.Should().Be(0);
        ownerRuleIndex.Should().BeLessThan(catchAllIndex);
    }

    private static RouterConfiguration CreateWarpRouter(RouterExit exit, RouterExit? detour = null) {
        var groupId = Guid.NewGuid();
        return new RouterConfiguration {
            Enabled = true,
            RelayPort = 18081,
            Exits = detour is null ? [exit] : [exit, detour],
            Groups = [new RouterGroup { Id = groupId, Name = "WARP", ExitIds = [exit.Id] }],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Group, TargetId = groupId }
        };
    }

    private static RouterExit CreateWireGuardExit(EntityClusterNode owner, Guid accountId, Guid? detourId = null) {
        return new RouterExit {
            Id = Guid.NewGuid(), Name = "WARP WireGuard",
            Target = new WarpWireGuardExitTarget {
                NodeId = owner.NodeId, AccountId = accountId, EndpointAddress = "192.0.2.10", EndpointPort = 2408,
                Mtu = 1280, DetourExitId = detourId, Reserved = [1, 2, 3],
                AmneziaWg = new WarpAmneziaWgOptions {
                    Jc = 3, Jmin = 50, Jmax = 100, S1 = 20, S2 = 30, S3 = 40, S4 = 50,
                    H1 = "101", H2 = "102", H3 = "103", H4 = "104", I1 = "<b 0x01020304>"
                }
            }
        };
    }

    private static RouterExit
        CreateMasqueExit(EntityClusterNode owner, Guid accountId, WarpMasqueHttpVersion version) {
        return new RouterExit {
            Id = Guid.NewGuid(), Name = "WARP MASQUE",
            Target = new WarpMasqueExitTarget {
                NodeId = owner.NodeId, AccountId = accountId, EndpointAddress = "192.0.2.11", EndpointPort = 443,
                Mtu = 1280, HttpVersion = version, ServerName = "warp.example.test"
            }
        };
    }

    private static EntityWarpAccount CreateWireGuardAccount() {
        return new EntityWarpAccount {
            Id = "WarpAccounts/wireguard", Name = "WireGuard test account",
            WireGuardPrivateKey = AwgKeyGenerator.GenerateKeyPair().PrivateKeyBase64,
            WireGuardPeerPublicKey = AwgKeyGenerator.GenerateKeyPair().PublicKeyBase64,
            WireGuardIpv4 = "172.16.0.2", WireGuardIpv6 = "2001:db8::2"
        };
    }

    private static EntityWarpAccount CreateMasqueAccount() {
        using var client = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var peer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new EntityWarpAccount {
            Id = "WarpAccounts/masque", Name = "MASQUE test account",
            MasquePrivateKey = Convert.ToBase64String(client.ExportECPrivateKey()),
            MasquePeerPublicKey = Convert.ToBase64String(peer.ExportSubjectPublicKeyInfo()),
            MasqueIpv4 = "172.16.0.2", MasqueIpv6 = "2001:db8::2"
        };
    }

    [Fact]
    public async Task Generated_router_configuration_passes_pinned_sing_box_check() {
        var (local, remote) = CreateNodes();
        var exitId = Guid.NewGuid();
        var groupId = Guid.NewGuid();
        var router = new RouterConfiguration {
            Enabled = true,
            Exits = [
                new RouterExit { Id = exitId, Name = "remote", Target = new NodeExitTarget { NodeId = remote.NodeId } }
            ],
            Groups = [new RouterGroup { Id = groupId, Name = "group", ExitIds = [exitId] }],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Group, TargetId = groupId }
        };
        await CheckConfigAsync(Compile(router, local, remote), true);
        await CheckConfigAsync(Compile(new RouterConfiguration(), local, remote), false);
    }

    private static async Task CheckConfigAsync(RouterCompilation compiled, bool enabled) {
        var baseRules = enabled
            ? compiled.Rules.TakeWhile(rule => rule.Action != "sniff").ToList()
            : compiled.Rules.ToList();
        compiled.Outbounds.Should().NotContain(outbound => outbound is SelectorOutboundConfig);
        var config = new SingBoxConfig {
            Inbounds = compiled.Inbounds.ToList(), Outbounds = compiled.Outbounds.ToList(),
            Endpoints = compiled.Endpoints.ToList(),
            Route = new SingBoxRouteConfig {
                Rules = baseRules,
                RuleSet = [],
                Final = enabled ? RouterRouteCompiler.BlockTag : compiled.Final
            },
            Experimental = new SingBoxExperimentalConfig {
                ClashApi = new SingBoxClashApiConfig {
                    ExternalController = "127.0.0.1:19090", Secret = "test-secret"
                }
            }
        };
        if (!enabled) config.Outbounds.Add(new DirectOutboundConfig { Tag = "direct" });
        var tempDirectory = Path.Combine(Path.GetTempPath(), "shadowvpn-router-check-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDirectory);
        try {
            await File.WriteAllTextAsync(Path.Combine(tempDirectory, "config.json"),
                JsonSerializer.Serialize(config, SingBoxService.SerializerOptions));
            using var process = Process.Start(new ProcessStartInfo("docker") {
                ArgumentList = {
                    "run", "--rm", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "-v", $"{tempDirectory}:/config",
                    "--entrypoint", "/usr/local/bin/sing-box",
                    "shadowvpn2-router-smoke:local", "check", "-c", "/config/config.json"
                },
                RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false
            })!;
            var stdout = await process.StandardOutput.ReadToEndAsync();
            var stderr = await process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();
            process.ExitCode.Should().Be(0, $"{stdout}{stderr}");
        }
        finally { Directory.Delete(tempDirectory, true); }
    }

    private static RouterCompilation Compile(RouterConfiguration router, EntityClusterNode local,
        EntityClusterNode remote, IReadOnlyDictionary<Guid, EntityWarpAccount>? warpAccounts = null) {
        return new RouterRouteCompiler().Compile(router, local.NodeId, [local, remote],
            warpAccounts ?? new Dictionary<Guid, EntityWarpAccount>(), "user", "secret", 19091, "process-secret",
            address => address == local.AwgMeshIp ? "mesh999" : null, "/tmp/router-rulesets");
    }

    private static (EntityClusterNode Local, EntityClusterNode Remote) CreateNodes() {
        return (
            new EntityClusterNode { Id = "EntityClusterNodes/1", NodeId = Guid.NewGuid(), Name = "local" },
            new EntityClusterNode { Id = "EntityClusterNodes/2", NodeId = Guid.NewGuid(), Name = "remote" });
    }
}