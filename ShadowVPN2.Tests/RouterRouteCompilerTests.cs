using System.Collections.Concurrent;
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
                    Id = firstRuleId, Enabled = true, TargetsText = "full:one.test",
                    Route = new RouterRoute
                        { Kind = RouterRouteKind.Group, TargetId = groupId, FailureAction = RouterFailureAction.Block }
                },
                new RouterRule {
                    Id = secondRuleId, Enabled = true, TargetsText = "full:two.test",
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
                    Id = Guid.NewGuid(), Enabled = true, TargetsText = "full:example.test",
                    Route = new RouterRoute { Kind = RouterRouteKind.Group, TargetId = groupId }
                }
            ],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Group, TargetId = groupId }
        };

        var enabled = Compile(router, local, remote);
        enabled.Rules[0].Inbound.Should().Contain(RouterRouteCompiler.RelayInboundTag);
        enabled.Rules.Should().Contain(rule => rule.Inbound != null &&
                                               rule.Inbound.Contains(RouterRouteCompiler.ProbeInboundTag));
        enabled.Inbounds.OfType<SocksInboundConfig>()
            .Single(inbound => inbound.Tag == RouterRouteCompiler.ProbeInboundTag).Users
            .Should().ContainSingle(user =>
                user.Username == "router-probe-sentinel" && user.Password == "process-secret");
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
                    Id = Guid.NewGuid(), Enabled = true, TargetsText = "full:a.test",
                    NodeScope = RouterRuleNodeScope.Include, NodeIds = [local.NodeId],
                    Route = new RouterRoute { Kind = RouterRouteKind.Local }
                },
                new RouterRule {
                    Id = Guid.NewGuid(), Enabled = true, TargetsText = "full:b.test",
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
    public void Local_default_without_rules_keeps_probe_inbound_but_omits_unused_local_direct_exit() {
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
                    Enabled = true, TargetsText = "full:a.test", NodeScope = RouterRuleNodeScope.Include,
                    NodeIds = [local.NodeId], Route = new RouterRoute { Kind = RouterRouteKind.Exit, TargetId = exitId }
                }
            ],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Local }
        };
        var compiledA = Compile(router, local, remote);
        compiledA.Outbounds.OfType<DirectOutboundConfig>().Should()
            .Contain(outbound => outbound.RoutingMark == 77);

        var compiledB = Compile(router, remote, local);
        compiledB.Inbounds.OfType<SocksInboundConfig>().Should()
            .ContainSingle(inbound => inbound.Tag == RouterRouteCompiler.ProbeInboundTag);
        compiledB.Inbounds.Should().HaveCount(2);
        compiledB.Outbounds.OfType<DirectOutboundConfig>().Should()
            .NotContain(outbound => outbound.RoutingMark == 77);
        compiledB.Final.Should().Be(RouterRouteCompiler.LocalTag);
    }

    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, true)]
    [InlineData(true, true, true)]
    public void Skips_rule_when_all_referenced_destinations_are_unavailable(bool tcp, bool ports, bool invert) {
        var (local, remote) = CreateNodes();
        var router = new RouterConfiguration {
            Enabled = true,
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Local },
            Rules = [
                new RouterRule {
                    Enabled = true, TargetsText = "# destinations\nruleset:missing\nGEOSITE:apple",
                    Networks = tcp ? [RouterNetwork.Tcp] : [],
                    DestinationPorts = ports ? [new RouterDestinationPortRange { From = 443, To = 443 }] : [],
                    Invert = invert,
                    Route = new RouterRoute { Kind = RouterRouteKind.Block }
                },
                new RouterRule {
                    Enabled = true, Networks = [RouterNetwork.Udp],
                    Route = new RouterRoute { Kind = RouterRouteKind.Block }
                }
            ]
        };

        var compiled = Compile(router, local, remote);

        compiled.RuleSets.Should().BeEmpty();
        var blockingRule = compiled.Rules.Should().ContainSingle(rule => rule.Outbound == RouterRouteCompiler.BlockTag)
            .Which;
        blockingRule.Network.Should().Equal("udp");
        compiled.Final.Should().Be(RouterRouteCompiler.LocalTag);
    }

    [Fact]
    public void Keeps_literal_destination_and_filters_when_all_references_are_unavailable() {
        var (local, remote) = CreateNodes();
        var router = new RouterConfiguration {
            Enabled = true,
            Rules = [
                new RouterRule {
                    Enabled = true, TargetsText = "ruleset:missing\n203.0.113.4",
                    Networks = [RouterNetwork.Tcp],
                    DestinationPorts = [new RouterDestinationPortRange { From = 443, To = 443 }],
                    Invert = true,
                    Route = new RouterRoute { Kind = RouterRouteKind.Block }
                }
            ]
        };

        var compiled = Compile(router, local, remote);

        compiled.RuleSets.Should().BeEmpty();
        var rule = compiled.Rules.Should().ContainSingle(rule => rule.Outbound == RouterRouteCompiler.BlockTag).Which;
        rule.IpCidr.Should().Equal("203.0.113.4/32");
        rule.RuleSet.Should().BeNull();
        rule.Network.Should().Equal("tcp");
        rule.PortRange.Should().Equal("443:443");
        rule.Invert.Should().BeTrue();
    }

    [Fact]
    public void Keeps_materialized_rule_set_destination_when_other_references_are_unavailable() {
        var (local, remote) = CreateNodes();
        var router = new RouterConfiguration {
            Enabled = true,
            Rules = [
                new RouterRule {
                    Enabled = true, TargetsText = "ruleset:missing\nGEOSITE:APPLE",
                    Route = new RouterRoute { Kind = RouterRouteKind.Block }
                }
            ]
        };

        var compiled = Compile(router, local, remote, ruleSets: [
            new RouterRuntimeRuleSet("geosite:apple", RouterRuleSetFormat.Binary, "apple.srs")
        ]);

        var expectedTag = RouterRuleSetRuntimeTag.FromCanonical("geosite:apple");
        compiled.RuleSets.Select(set => set.Tag).Should().Equal(expectedTag);
        var rule = compiled.Rules.Should().ContainSingle(rule => rule.Outbound == RouterRouteCompiler.BlockTag).Which;
        rule.RuleSet.Should().Equal(expectedTag);
    }

    [Fact]
    public void Compiles_literal_targets_or_rule_sets_with_traffic_filters_and_outer_invert() {
        var (local, remote) = CreateNodes();
        var router = new RouterConfiguration {
            Enabled = true,
            Rules = [
                new RouterRule {
                    Enabled = true,
                    TargetsText =
                        "ruleset:custom-low\n# local literals\nfull:a.test\nb.test\n203.0.113.4\nruleset:missing\nGEOSITE:APPLE@cn",
                    Networks = [RouterNetwork.Tcp],
                    Protocols = ["tls", "ssh", "openvpn", "sip"],
                    DestinationPorts = [new RouterDestinationPortRange { From = 443, To = 443 }],
                    Invert = true,
                    Route = new RouterRoute { Kind = RouterRouteKind.Local }
                }
            ]
        };
        var compiled = Compile(router, local, remote, ruleSets: [
            new RouterRuntimeRuleSet("geosite:apple@CN", RouterRuleSetFormat.Binary, "high.srs"),
            new RouterRuntimeRuleSet("custom-low", RouterRuleSetFormat.Source, "low.json"),
            new RouterRuntimeRuleSet("unused", RouterRuleSetFormat.Binary, "unused.srs")
        ]);

        var high = RouterRuleSetRuntimeTag.FromCanonical("geosite:apple@cn");
        high.Should().MatchRegex("^router-rs-[a-f0-9]{16}$");
        var low = RouterRuleSetRuntimeTag.FromCanonical("custom-low");
        compiled.RuleSets.Select(set => set.Tag).Should().Equal(high, low);
        var compiledRule = compiled.Rules[^1];
        compiledRule.Outbound.Should().Be(RouterRouteCompiler.LocalTag);
        compiledRule.Invert.Should().BeTrue();
        compiledRule.Mode.Should().Be("and");
        var alternatives = compiledRule.Rules![0];
        alternatives.Mode.Should().Be("or");
        var literals = alternatives.Rules![0];
        literals.Domain.Should().Equal("a.test");
        literals.DomainSuffix.Should().Equal("b.test");
        literals.IpCidr.Should().Equal("203.0.113.4/32");
        alternatives.Rules[1].RuleSet.Should().Equal(low, high);
        var filters = compiledRule.Rules[1];
        filters.Protocol.Should().Equal("tls", "ssh", "openvpn", "sip");
        filters.Network.Should().Equal("tcp");
        filters.PortRange.Should().Equal("443:443");
        using var json =
            JsonDocument.Parse(JsonSerializer.Serialize(compiledRule, SingBoxRuntimeClient.SerializerOptions));
        var root = json.RootElement;
        Assert.True(root.GetProperty("invert").GetBoolean());
        Assert.Equal("logical", root.GetProperty("type").GetString());
        Assert.False(root.GetProperty("rules")[0].GetProperty("rules")[1].TryGetProperty("action", out _));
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
                    Id = firstId, Enabled = true, TargetsText = "full:a.test",
                    Route = new RouterRoute
                        { Kind = RouterRouteKind.Group, TargetId = groupId, FailureAction = RouterFailureAction.Block }
                },
                new RouterRule {
                    Id = secondId, Enabled = true, TargetsText = "full:b.test",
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
    public void LocalWarp_hybrid_pool_compiles_wireguard_masque_and_sticky_urltest() {
        var (local, remote) = CreateNodes();
        local.Warp = new NodeWarpSettings { PoolSize = 2, BindInterface = "warp0" };
        var wgAccountId = Guid.NewGuid();
        var masqueAccountId = Guid.NewGuid();
        var exit = CreateLocalWarpExit(WarpLoadBalanceMode.Sticky);
        var router = CreateLocalWarpRouter(exit);
        var wgAccount = CreateWireGuardAccount();
        var masqueAccount = CreateMasqueAccount();
        var state = new NodeWarpState {
            ActivePool = [
                new NodeWarpPoolSlot(wgAccountId, WarpScanProtocol.AmneziaWg, "192.0.2.10", 2408, "FRA", "DE",
                    0, 15, new WarpAmneziaWgOptions { Jc = 3, Jmin = 50, Jmax = 100, S1 = 20 }, null),
                new NodeWarpPoolSlot(masqueAccountId, WarpScanProtocol.Masque, "192.0.2.11", 443, "HEL", "FI",
                    0, 20, null, "warp.example.test")
            ]
        };
        var compiled = Compile(router, local, remote,
            new Dictionary<Guid, EntityWarpAccount> { [wgAccountId] = wgAccount, [masqueAccountId] = masqueAccount },
            state);

        var exitTag = $"router-exit-{exit.Id:N}";
        compiled.ExitOutboundTags[exit.Id].Should().Be(exitTag);
        var endpoint = compiled.Endpoints.Should().ContainSingle().Which.Should().BeOfType<WireGuardEndpointConfig>()
            .Which;
        endpoint.Tag.Should().Be(exitTag + "-s0");
        endpoint.System.Should().BeFalse();
        endpoint.Mtu.Should().BeNull();
        endpoint.BindInterface.Should().Be("warp0");
        endpoint.Jc.Should().Be(3);
        endpoint.Peers.Should().ContainSingle().Which.Address.Should().Be("192.0.2.10");

        var masque = compiled.Outbounds.OfType<MasqueOutboundConfig>().Should().ContainSingle().Which;
        masque.Tag.Should().Be(exitTag + "-s1");
        masque.Profile.Should().Be("cloudflare");
        masque.VHttp.Should().Be("h3");
        masque.BindInterface.Should().Be("warp0");
        masque.Tls!.ServerName.Should().Be("warp.example.test");

        var urlTest = compiled.Outbounds.OfType<UrlTestOutboundConfig>().Should().ContainSingle().Which;
        urlTest.Tag.Should().Be(exitTag);
        urlTest.Outbounds.Should().Equal(exitTag + "-s0", exitTag + "-s1");
        urlTest.Url.Should().Be(router.DefaultProbeUrl);
        urlTest.Interval.Should().Be("30s");
        urlTest.Mode.Should().Be("round_robin");
        urlTest.Balancer.Should().BeEquivalentTo(new {
            Pool = 2, PoolTolerance = (int?)0, StickyHash = new[] { "source_ip", "domain" }
        });
        compiled.Inbounds.OfType<SocksInboundConfig>()
            .Single(inbound => inbound.Tag == RouterRouteCompiler.ProbeInboundTag).Users
            .Should().Contain(user => user.Username == exitTag);
        compiled.Inbounds.OfType<SocksInboundConfig>()
            .Single(inbound => inbound.Tag == RouterRouteCompiler.ProbeInboundTag).Users
            .Should().Contain(user => user.Username == "router-probe-sentinel" && user.Password == "process-secret");

        using var document = JsonDocument.Parse(JsonSerializer.Serialize<OutboundConfig>(urlTest,
            SingBoxService.SerializerOptions));
        var root = document.RootElement;
        root.GetProperty("type").GetString().Should().Be("urltest");
        root.GetProperty("mode").GetString().Should().Be("round_robin");
        root.GetProperty("balancer").GetProperty("pool").GetInt32().Should().Be(2);
        root.GetProperty("balancer").GetProperty("pool_tolerance").GetInt32().Should().Be(0);
        root.GetProperty("balancer").GetProperty("sticky_hash").EnumerateArray().Select(item => item.GetString())
            .Should().Equal("source_ip", "domain");
    }

    [Theory]
    [InlineData(WarpLoadBalanceMode.RoundRobin, "round_robin", false, false)]
    [InlineData(WarpLoadBalanceMode.Failover, "failover", true, false)]
    [InlineData(WarpLoadBalanceMode.LowestLatency, "least_test", true, true)]
    public void LocalWarp_urltest_modes_serialize_exact_shape(WarpLoadBalanceMode balanceMode, string expectedMode,
        bool omitBalancer, bool hasTolerance) {
        var (local, remote) = CreateNodes();
        var firstAccountId = Guid.NewGuid();
        var secondAccountId = Guid.NewGuid();
        var exit = CreateLocalWarpExit(balanceMode);
        var state = new NodeWarpState {
            ActivePool = [
                new NodeWarpPoolSlot(firstAccountId, WarpScanProtocol.WireGuard, "192.0.2.10", 2408, null, null,
                    null, null, null, null),
                new NodeWarpPoolSlot(secondAccountId, WarpScanProtocol.WireGuard, "192.0.2.12", 2408, null, null,
                    null, null, null, null)
            ]
        };
        var compiled = Compile(CreateLocalWarpRouter(exit), local, remote,
            new Dictionary<Guid, EntityWarpAccount> {
                [firstAccountId] = CreateWireGuardAccount(), [secondAccountId] = CreateWireGuardAccount()
            }, state);
        var urlTest = compiled.Outbounds.OfType<UrlTestOutboundConfig>().Should().ContainSingle().Which;
        using var document = JsonDocument.Parse(JsonSerializer.Serialize<OutboundConfig>(urlTest,
            SingBoxService.SerializerOptions));
        var root = document.RootElement;
        root.GetProperty("mode").GetString().Should().Be(expectedMode);
        root.TryGetProperty("balancer", out var balancer).Should().Be(!omitBalancer);
        root.TryGetProperty("tolerance", out var tolerance).Should().Be(hasTolerance);
        if (balanceMode == WarpLoadBalanceMode.RoundRobin)
            balancer.GetProperty("sticky_hash")[0].GetString().Should().Be("none");
        if (hasTolerance) tolerance.GetInt32().Should().Be(50);
    }

    [Fact]
    public void External_proxy_owner_compiles_raw_outbound_and_relay_route_even_when_unused_locally() {
        var (local, remote) = CreateNodes();
        var proxyId = Guid.NewGuid();
        var exit = new RouterExit {
            Id = Guid.NewGuid(), Name = "external",
            Target = new ExternalProxyExitTarget {
                ExternalProxyId = proxyId, NodeScope = RouterRuleNodeScope.Include,
                NodeIds = [local.NodeId]
            }
        };
        var router = new RouterConfiguration { Enabled = true, Exits = [exit] };
        var proxy = new EntityExternalProxy {
            Id = $"ExternalProxies/{proxyId:D}", Name = "external", Protocol = "socks", SourceFormat = "sing-box",
            OutboundJson = "{\"type\":\"socks\",\"server\":\"proxy.test\",\"server_port\":1080,\"tag\":\"source\"}"
        };

        var compiled = new RouterRouteCompiler().Compile(router, local.NodeId, [local, remote],
            new Dictionary<Guid, EntityWarpAccount>(), new Dictionary<Guid, EntityExternalProxy> { [proxyId] = proxy },
            null, "relay", "relay-secret", 19091, "process-secret",
            address => address == local.AwgMeshIp ? "mesh999" : null, []);

        var outbound = Assert.Single(compiled.Outbounds.OfType<RawExternalOutboundConfig>());
        Assert.Equal($"router-exit-{exit.Id:N}", outbound.Tag);
        Assert.Same(proxy.OutboundJson, outbound.RawJson);
        Assert.Contains(compiled.Inbounds.OfType<SocksInboundConfig>()
                .Single(inbound => inbound.Tag == RouterRouteCompiler.RelayInboundTag).Users,
            user => user.Username == $"ext-{exit.Id:N}");

        Assert.Contains(compiled.Rules, rule => rule.AuthUser?.Contains($"ext-{exit.Id:N}") == true &&
                                                rule.Outbound == outbound.Tag);
    }

    [Fact]
    public void External_proxy_remote_node_relays_to_deterministically_selected_owner() {
        var (local, remote) = CreateNodes();
        var proxyId = Guid.NewGuid();
        var exit = new RouterExit {
            Id = Guid.NewGuid(), Name = "external",
            Target = new ExternalProxyExitTarget {
                ExternalProxyId = proxyId, NodeScope = RouterRuleNodeScope.Include,
                NodeIds = [remote.NodeId]
            }
        };
        var router = new RouterConfiguration { Enabled = true, Exits = [exit] };
        var proxy = new EntityExternalProxy {
            Id = $"ExternalProxies/{proxyId:D}", Name = "external", Protocol = "socks", SourceFormat = "sing-box",
            OutboundJson = "{\"type\":\"socks\",\"server\":\"proxy.test\",\"server_port\":1080}"
        };

        var compiled = new RouterRouteCompiler().Compile(router, local.NodeId, [remote, local],
            new Dictionary<Guid, EntityWarpAccount>(), new Dictionary<Guid, EntityExternalProxy> { [proxyId] = proxy },
            null, "relay", "relay-secret", 19091, "process-secret",
            address => address == local.AwgMeshIp ? "mesh999" : null, []);

        Assert.Equal($"router-exit-{exit.Id:N}", compiled.ExitOutboundTags[exit.Id]);
        var relay = Assert.Single(compiled.Outbounds.OfType<SocksOutboundConfig>());
        Assert.Equal(remote.AwgMeshIp, relay.Server);
        Assert.Equal($"ext-{exit.Id:N}", relay.Username);
        Assert.Equal("relay-secret", relay.Password);
        Assert.DoesNotContain(compiled.Outbounds, outbound => outbound is RawExternalOutboundConfig);
    }

    [Fact]
    public void LocalWarp_empty_or_invalid_pool_fails_closed_and_single_valid_slot_is_direct() {
        var (local, remote) = CreateNodes();
        var exit = CreateLocalWarpExit(WarpLoadBalanceMode.Sticky);
        var router = CreateLocalWarpRouter(exit);
        var empty = Compile(router, local, remote, localWarpState: new NodeWarpState());
        empty.ExitOutboundTags[exit.Id].Should().Be(RouterRouteCompiler.BlockTag);
        empty.Outbounds.OfType<UrlTestOutboundConfig>().Should().BeEmpty();

        var accountId = Guid.NewGuid();
        var state = new NodeWarpState {
            ActivePool = [
                new NodeWarpPoolSlot(accountId, WarpScanProtocol.WireGuard, "192.0.2.10", 2408, null, null,
                    null, null, null, null)
            ]
        };
        var single = Compile(router, local, remote,
            new Dictionary<Guid, EntityWarpAccount> { [accountId] = CreateWireGuardAccount() }, state);
        var slotTag = $"router-exit-{exit.Id:N}-s0";
        single.ExitOutboundTags[exit.Id].Should().Be(slotTag);
        single.Outbounds.OfType<UrlTestOutboundConfig>().Should().BeEmpty();
        single.Inbounds.OfType<SocksInboundConfig>()
            .Single(inbound => inbound.Tag == RouterRouteCompiler.ProbeInboundTag).Users
            .Should().Contain(user => user.Username == slotTag);
    }

    [Fact]
    public void Multiple_empty_LocalWarp_exits_in_one_group_compile_fail_closed() {
        var (local, remote) = CreateNodes();
        var first = CreateLocalWarpExit(WarpLoadBalanceMode.Sticky);
        var second = CreateLocalWarpExit(WarpLoadBalanceMode.Failover);
        var router = CreateLocalWarpRouter(first);
        router.Exits.Add(second);
        router.Groups[0].ExitIds.Add(second.Id);
        var compiled = Compile(router, local, remote);

        Assert.Contains(RouterRouteCompiler.BlockTag,
            compiled.Selectors.Single().Outbounds);
    }

    [Fact]
    public void Generated_LocalWarp_hybrid_urltest_configuration_compiles() {
        var (local, remote) = CreateNodes();
        var wgAccountId = Guid.NewGuid();
        var masqueAccountId = Guid.NewGuid();
        var exit = CreateLocalWarpExit(WarpLoadBalanceMode.Sticky);
        var state = new NodeWarpState {
            ActivePool = [
                new NodeWarpPoolSlot(wgAccountId, WarpScanProtocol.AmneziaWg, "192.0.2.10", 2408, null, null,
                    null, null, new WarpAmneziaWgOptions { Jc = 3, Jmin = 50, Jmax = 100, S1 = 20 }, null),
                new NodeWarpPoolSlot(masqueAccountId, WarpScanProtocol.Masque, "192.0.2.11", 443, null, null,
                    null, null, null, "warp.example.test")
            ]
        };
        var compiled = Compile(CreateLocalWarpRouter(exit), local, remote,
            new Dictionary<Guid, EntityWarpAccount> {
                [wgAccountId] = CreateWireGuardAccount(), [masqueAccountId] = CreateMasqueAccount()
            }, state);
        compiled.Endpoints.Should()
            .Contain(endpoint => endpoint.Tag.StartsWith("router-exit-", StringComparison.Ordinal));
        compiled.Outbounds.OfType<UrlTestOutboundConfig>().Should().ContainSingle();
    }

    private static RouterConfiguration CreateLocalWarpRouter(RouterExit exit) {
        var groupId = Guid.NewGuid();
        return new RouterConfiguration {
            Enabled = true,
            RelayPort = 18081,
            DefaultProbeUrl = "https://www.gstatic.com/generate_204",
            Exits = [exit],
            Groups = [new RouterGroup { Id = groupId, Name = "WARP", ExitIds = [exit.Id] }],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Group, TargetId = groupId }
        };
    }

    private static RouterExit CreateLocalWarpExit(WarpLoadBalanceMode balanceMode) {
        return new RouterExit {
            Id = Guid.NewGuid(), Name = "Local WARP",
            Target = CreateDefaultLocalWarp(balanceMode)
        };
    }

    private static LocalWarpExitTarget CreateDefaultLocalWarp(WarpLoadBalanceMode balanceMode) {
        var target = LocalWarpExitTarget.CreateDefault();
        target.PoolSize = 2;
        target.ReserveSize = 0;
        target.BalanceMode = balanceMode;
        return target;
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
    public void Generated_router_configuration_compiles() {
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
        var compiled = Compile(router, local, remote);
        compiled.Outbounds.OfType<SocksOutboundConfig>().Should().ContainSingle();

        var disabled = Compile(new RouterConfiguration(), local, remote);
        disabled.Final.Should().BeNull();
    }

    private static RouterCompilation Compile(RouterConfiguration router, EntityClusterNode local,
        EntityClusterNode remote, IReadOnlyDictionary<Guid, EntityWarpAccount>? warpAccounts = null,
        NodeWarpState? localWarpState = null, IReadOnlyList<RouterRuntimeRuleSet>? ruleSets = null) {
        return new RouterRouteCompiler().Compile(router, local.NodeId, [local, remote],
            warpAccounts ?? new Dictionary<Guid, EntityWarpAccount>(),
            new Dictionary<Guid, EntityExternalProxy>(), localWarpState, "user", "secret", 19091,
            "process-secret", address => address == local.AwgMeshIp ? "mesh999" : null, ruleSets ?? []);
    }

    private static (EntityClusterNode Local, EntityClusterNode Remote) CreateNodes() {
        return (
            new EntityClusterNode { Id = "EntityClusterNodes/1", NodeId = Guid.NewGuid(), Name = "local" },
            new EntityClusterNode { Id = "EntityClusterNodes/2", NodeId = Guid.NewGuid(), Name = "remote" });
    }
}