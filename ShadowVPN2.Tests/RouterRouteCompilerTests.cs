using AwesomeAssertions;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Data.SingBox.Models;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class RouterRouteCompilerTests {
    [Fact]
    public void Compiles_native_failover_with_health_settings_and_no_probe_inbound() {
        var (local, remote) = Nodes();
        var localExit = new RouterExit
            { Id = Guid.NewGuid(), Name = "local", Target = new LocalDirectExitTarget(), Tags = ["eu"] };
        var remoteExit = new RouterExit {
            Id = Guid.NewGuid(), Name = "remote", Target = new ExternalProxyExitTarget {
                Protocol = "vless", OutboundJson = "{\"type\":\"socks\"}", NodeScope = RouterRuleNodeScope.Include,
                NodeIds = [remote.NodeId]
            },
            Tags = ["eu"]
        };
        var policy = new RouterPolicy {
            Id = Guid.NewGuid(), Name = "EU", ProbeIntervalSeconds = 30,
            ProbeTimeoutMs = 5000, SwitchToleranceMs = 50, FailThreshold = 2, RecoverThreshold = 2,
            ReactiveFailover = true, Tiers = [new RouterPolicyTier { Include = ["#eu"] }]
        };
        var router = new RouterConfiguration {
            Enabled = true, Exits = [localExit, remoteExit], Policies = [policy],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Policy, TargetId = policy.Id }
        };

        var compiled = Compile(router, local, remote);
        var failover = Assert.Single(compiled.Failovers, value => value.Tag == $"router-policy-{policy.Id:N}");
        failover.Tiers.Should().NotBeEmpty();
        failover.Fallback.Should().Be(RouterRouteCompiler.BlockTag);
        failover.Interval.Should().Be("30s");
        failover.Timeout.Should().Be("5000ms");
        failover.Tolerance.Should().Be(50);
        failover.FailThreshold.Should().Be(2);
        failover.RecoverThreshold.Should().Be(2);
        failover.ReactiveFailover.Should().BeTrue();
        compiled.Inbounds.Should()
            .NotContain(inbound => inbound.Tag.Contains("probe", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Local_first_splits_local_and_mesh_candidates_and_pure_fastest_combines_them() {
        var (local, remote) = Nodes();
        var exit = new RouterExit {
            Id = Guid.NewGuid(), Name = "scoped", Target = new ExternalProxyExitTarget {
                Protocol = "trojan", OutboundJson = "{\"type\":\"socks\"}", NodeScope = RouterRuleNodeScope.All
            },
            Tags = ["shared"]
        };
        var localFirst = new RouterPolicy {
            Name = "local", Tiers = [
                new RouterPolicyTier {
                    Include = ["#shared"], MeshStrategy = RouterPolicyMeshStrategy.LocalFirst
                }
            ]
        };
        var pure = new RouterPolicy {
            Name = "pure", ProbeUrlOverride = "https://probe.example/test", Tiers = [
                new RouterPolicyTier {
                    Include = ["#shared"], MeshStrategy = RouterPolicyMeshStrategy.PureFastest
                }
            ]
        };
        var router = new RouterConfiguration {
            Enabled = true, Exits = [exit], Policies = [localFirst, pure],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Policy, TargetId = localFirst.Id }
        };
        var compiled = Compile(router, local, remote);
        var localFirstRoute = compiled.Rules.Last(rule => rule.Action == "route" && rule.Outbound is not null).Outbound;
        compiled.Failovers.Single(value => value.Tag == localFirstRoute).Tiers.Should().HaveCount(2);
        compiled.Failovers.Single(value => value.Tiers.Count == 1).Tiers.Should().ContainSingle();
    }

    [Fact]
    public void Remote_node_relay_username_matches_receiver_auth_user_exactly() {
        var nodeA = new EntityClusterNode { Id = "EntityClusterNodes/1", NodeId = Guid.NewGuid(), Name = "A" };
        var nodeB = new EntityClusterNode { Id = "EntityClusterNodes/2", NodeId = Guid.NewGuid(), Name = "B" };
        var policy = new RouterPolicy {
            Name = "Route to B", Tiers = [new RouterPolicyTier { Include = [$"node:{nodeB.NodeId:N}"] }]
        };
        var router = new RouterConfiguration {
            Enabled = true,
            Policies = [policy],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Policy, TargetId = policy.Id }
        };
        var compiler = new RouterRouteCompiler();
        var compiledA = compiler.Compile(router, nodeA.NodeId, [nodeA, nodeB],
            new Dictionary<Guid, EntityWarpAccount>(), null, "relay", "secret",
            address => address == nodeA.AwgMeshIp ? "mesh0" : null, []);
        var outbound = Assert.Single(compiledA.Outbounds.OfType<SocksOutboundConfig>(),
            item => item.Server == nodeB.AwgMeshIp);

        var compiledB = compiler.Compile(router, nodeB.NodeId, [nodeA, nodeB],
            new Dictionary<Guid, EntityWarpAccount>(), null, "relay", "secret",
            address => address == nodeB.AwgMeshIp ? "mesh0" : null, []);
        var receiveRule = Assert.Single(compiledB.Rules, rule =>
            rule.Inbound?.Contains(RouterRouteCompiler.RelayInboundTag) == true &&
            rule.Outbound == RouterRouteCompiler.LocalTag);

        Assert.Equal(outbound.Username, Assert.Single(receiveRule.AuthUser!));
        Assert.Equal($"{RouterRouteCompiler.RuntimeNodeTagPrefix}{nodeB.NodeId:D}", outbound.Username);
    }

    [Fact]
    public void Relay_auth_routes_to_its_hosted_exit_without_mesh_bounce_and_sniff_follows_relay_rules() {
        var (local, remote) = Nodes();
        var exit = new RouterExit {
            Id = Guid.NewGuid(), Target = new ExternalProxyExitTarget {
                Protocol = "ss", OutboundJson = "{\"type\":\"socks\"}", NodeScope = RouterRuleNodeScope.Include,
                NodeIds = [local.NodeId]
            }
        };
        var router = new RouterConfiguration {
            Enabled = true, Exits = [exit],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Selector, TargetSelector = $"exit:{exit.Id:D}" }
        };
        var compiled = Compile(router, local, remote);
        var relayIndex = compiled.Rules.Select((rule, index) => (rule, index))
            .First(pair => pair.rule.Inbound?.Contains(RouterRouteCompiler.RelayInboundTag) == true).index;
        var sniffIndex = compiled.Rules.Select((rule, index) => (rule, index))
            .First(pair => pair.rule.Action == "sniff").index;
        relayIndex.Should().BeGreaterThanOrEqualTo(0);
        sniffIndex.Should().BeGreaterThan(relayIndex);
        compiled.Rules[relayIndex].Outbound.Should().Be($"router-exit-{exit.Id:N}");
        compiled.Rules[relayIndex].AuthUser.Should().ContainSingle().Which.Should().Be($"router-exit-{exit.Id:N}");
    }

    [Fact]
    public void Empty_policy_routes_directly_to_fallback_without_empty_failover() {
        var (local, remote) = Nodes();
        var policy = new RouterPolicy {
            Name = "empty", Fallback = RouterPolicyFallback.Local,
            Tiers = [new RouterPolicyTier { Include = ["#missing"] }]
        };
        var router = new RouterConfiguration {
            Enabled = true, Policies = [policy],
            DefaultRoute = new RouterRoute { Kind = RouterRouteKind.Policy, TargetId = policy.Id }
        };
        var compiled = Compile(router, local, remote);
        compiled.Failovers.Should().NotContain(value => value.Tag == $"router-policy-{policy.Id:N}");
        compiled.Final.Should().Be(RouterRouteCompiler.LocalTag);
    }

    private static RouterCompilation Compile(RouterConfiguration router, EntityClusterNode local,
        EntityClusterNode remote) {
        return new RouterRouteCompiler().Compile(router, local.NodeId, [local, remote],
            new Dictionary<Guid, EntityWarpAccount>(), null,
            "relay", "secret", address => address == local.AwgMeshIp ? "mesh0" : null, []);
    }

    private static (EntityClusterNode Local, EntityClusterNode Remote) Nodes() {
        return (new EntityClusterNode { Id = "EntityClusterNodes/1", NodeId = Guid.NewGuid(), Name = "local" },
            new EntityClusterNode { Id = "EntityClusterNodes/2", NodeId = Guid.NewGuid(), Name = "remote" });
    }
}