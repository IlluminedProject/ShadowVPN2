using ShadowVPN2.Contracts.Routing;
using Xunit;

namespace ShadowVPN2.Contracts.Tests;

public sealed class RouterPolicyResolverTests {
    [Fact]
    public void Resolves_ordered_includes_with_and_exclusions_and_no_duplicates() {
        var eu = Guid.NewGuid();
        var other = Guid.NewGuid();
        var direct = new RouterExit { Tags = ["eu"] };
        var proxy = new RouterExit { Target = new ExternalProxyExitTarget { Protocol = "hysteria2" }, Tags = ["eu"] };
        var settings = new RouterSettingsDto {
            Exits = [direct, proxy], NodeTags = [new RouterNodeTags { NodeId = eu, Tags = ["#EU"] }]
        };
        var resolver = new RouterPolicyResolver(settings, [eu, other]);
        var result = resolver.ResolveTier(new RouterPolicyTier {
            Include = ["proto:hy2", "type:node + #eu", "#eu", $"node:{other:N}"],
            Exclude = ["type:direct", $"node:{other:D}"]
        });

        Assert.Equal([proxy.Id, eu], result.Included.Select(atomic => atomic.Id));
        Assert.Equal([direct.Id, other], result.Excluded.Select(atomic => atomic.Id));
    }

    [Fact]
    public void Policy_reference_preserves_nested_exclusions_and_order() {
        var first = new RouterExit { Tags = ["fast"] };
        var second = new RouterExit { Tags = ["fast"] };
        var excluded = new RouterExit { Tags = ["fast", "slow"] };
        var inner = new RouterPolicy {
            Name = "Renamed policy", Tiers = [
                new RouterPolicyTier { Include = [$"exit:{second.Id:D}", "#fast"], Exclude = ["#slow"] },
                new RouterPolicyTier { Include = [$"exit:{first.Id:D}"] }
            ]
        };
        var resolver = new RouterPolicyResolver(new RouterSettingsDto {
            Exits = [first, second, excluded], Policies = [inner]
        }, []);
        var result = resolver.ResolveTier(new RouterPolicyTier {
            Include = [$"@{inner.Id:D} + #fast", $"exit:{first.Id:N}"]
        });

        Assert.Equal([second.Id, first.Id], result.Included.Select(atomic => atomic.Id));
    }

    [Fact]
    public void Mixed_and_or_expression_keeps_and_groups_separate() {
        var euNode = Guid.NewGuid();
        var proxyId = Guid.NewGuid();
        var proxy = new RouterExit {
            Id = proxyId, Tags = ["kz"], Target = new ExternalProxyExitTarget { Protocol = "vless" }
        };
        var resolver = new RouterPolicyResolver(new RouterSettingsDto {
            Exits = [proxy],
            NodeTags = [new RouterNodeTags { NodeId = euNode, Tags = ["eu"] }]
        }, [euNode]);

        var result = resolver.ResolveTier(new RouterPolicyTier {
            Include = ["type:node + #eu | type:proxy + #kz"]
        });

        Assert.Equal([euNode, proxyId], result.Included.Select(atomic => atomic.Id));
    }

    [Fact]
    public void And_binds_tighter_than_or_in_policy_expressions() {
        var euNode = Guid.NewGuid();
        var kzProxy = new RouterExit {
            Id = Guid.NewGuid(), Tags = ["kz"], Target = new ExternalProxyExitTarget { Protocol = "vless" }
        };
        var settings = new RouterSettingsDto {
            Exits = [kzProxy],
            NodeTags = [new RouterNodeTags { NodeId = euNode, Tags = ["eu"] }]
        };
        var resolver = new RouterPolicyResolver(settings, [euNode, Guid.NewGuid()]);

        var result = resolver.ResolveTier(new RouterPolicyTier {
            Include = ["type:node + #eu | type:proxy + #kz"]
        });

        Assert.Equal([euNode, kzProxy.Id], result.Included.Select(atomic => atomic.Id));
    }

    [Fact]
    public void Added_system_tag_provider_matches_without_a_policy_schema_change() {
        var nodeId = Guid.NewGuid();
        var resolver = new RouterPolicyResolver(new RouterSettingsDto(), [nodeId], atomic =>
            atomic.Id == nodeId ? ["environment:test"] : []);
        Assert.Equal(nodeId, Assert.Single(resolver.ResolveTier(new RouterPolicyTier {
            Include = ["type:node + environment:test"]
        }).Included).Id);
    }
}