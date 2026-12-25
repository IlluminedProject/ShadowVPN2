using Microsoft.AspNetCore.Components;
using ShadowVPN2.Contracts.Geo;
using ShadowVPN2.Contracts.Nodes;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Frontend.Components.Router;
using ShadowVPN2.Frontend.Pages;
using Xunit;

namespace ShadowVPN2.Frontend.Tests;

public sealed class RouterPageTests {
    [Fact]
    public void Reset_restores_the_saved_external_proxy_after_replacement() {
        const string original = "{\"type\":\"socks\"}";
        var target = new ExternalProxyExitTarget { OutboundJson = original, HasSecret = true };
        var router = new RouterSettingsDto { Exits = [new RouterExit { Target = target }] };
        var state = new RouterEditorState();
        state.MarkClean(router);
        target.OutboundJson = "{\"type\":\"trojan\"}";
        state.MarkDirty();

        var reset = Assert.IsType<ExternalProxyExitTarget>(Assert.Single(state.Reset().Exits).Target);
        Assert.Equal(original, reset.OutboundJson);
        Assert.True(reset.HasSecret);
        Assert.False(state.IsDirty);
    }

    [Fact]
    public void Admin_router_route_and_tabs_are_available() {
        var route = typeof(AdminRouter).GetCustomAttributes(typeof(RouteAttribute), true)
            .Cast<RouteAttribute>()
            .Single();

        Assert.Equal("/admin/router", route.Template);
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterRulesTab)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterExitsTab)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterPoliciesTab)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterPolicyDrawer)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterRuleSetsTab)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterSettingsTab)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterDrawer)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterRuleDrawer)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(ExternalProxyExitEditor)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterStatusTab)));
    }

    [Fact]
    public void Router_editor_state_tracks_dirty_and_clean_transitions() {
        var state = new RouterEditorState();

        Assert.False(state.IsDirty);
        state.MarkDirty();
        Assert.True(state.IsDirty);
        state.MarkClean(new RouterSettingsDto());
        Assert.False(state.IsDirty);
    }

    [Fact]
    public void Router_editor_state_reset_restores_scope_and_node_default_routes_from_snapshot() {
        var state = new RouterEditorState();
        var nodeId = Guid.NewGuid();
        var router = new RouterSettingsDto {
            Rules = [
                new RouterRule {
                    Name = "node rule",
                    NodeScope = RouterRuleNodeScope.Include,
                    NodeIds = [nodeId]
                }
            ],
            NodeDefaultRoutes = [
                new RouterNodeDefaultRoute {
                    NodeId = nodeId,
                    Route = new RouterRoute { Kind = RouterRouteKind.Block }
                }
            ]
        };
        state.MarkClean(router);

        router.Rules[0].NodeScope = RouterRuleNodeScope.Exclude;
        router.Rules[0].NodeIds.Clear();
        router.NodeDefaultRoutes[0].Route.Kind = RouterRouteKind.Policy;
        router.NodeDefaultRoutes[0].Route.TargetId = Guid.NewGuid();
        state.MarkDirty();

        var reset = state.Reset();

        Assert.False(state.IsDirty);
        Assert.Equal(RouterRuleNodeScope.Include, reset.Rules[0].NodeScope);
        Assert.Equal([nodeId], reset.Rules[0].NodeIds);
        Assert.Equal(RouterRouteKind.Block, reset.NodeDefaultRoutes[0].Route.Kind);
        Assert.NotSame(router.Rules[0].NodeIds, reset.Rules[0].NodeIds);
        Assert.NotSame(router.NodeDefaultRoutes[0].Route, reset.NodeDefaultRoutes[0].Route);

        reset.Rules[0].NodeIds.Clear();
        reset.NodeDefaultRoutes[0].Route.Kind = RouterRouteKind.Local;
        var secondReset = state.Reset();
        Assert.Equal([nodeId], secondReset.Rules[0].NodeIds);
        Assert.Equal(RouterRouteKind.Block, secondReset.NodeDefaultRoutes[0].Route.Kind);
    }

    [Fact]
    public void Reset_restores_literal_target_text_and_ordered_sources() {
        var state = new RouterEditorState();
        const string targets = "# Keep this comment\nfull:example.com\n192.0.2.0/24\nruleset:geosite-cn\n";
        var rule = new RouterRule {
            TargetsText = targets,
            DestinationPorts = [new RouterDestinationPortRange { From = 8000, To = 8100 }],
            Networks = [RouterNetwork.Tcp],
            Protocols = ["tls"],
            Invert = true
        };
        var first = new RouterRuleSetSource {
            Id = Guid.NewGuid(), Name = "First", Kind = RouterRuleSetSourceKind.Inline, InlineContent = "example.org"
        };
        var second = new RouterRuleSetSource
            { Id = Guid.NewGuid(), Name = "Second", Url = "https://example.org/rules.json" };
        var router = new RouterSettingsDto { Rules = [rule], RuleSetSources = [first, second] };
        state.MarkClean(router);
        rule.TargetsText = "keyword:changed";
        rule.DestinationPorts.Clear();
        rule.Protocols.Clear();
        rule.Invert = false;
        first.InlineContent = "changed.example.org";
        router.RuleSetSources.Reverse();
        state.MarkDirty();

        var restored = state.Reset();
        var restoredRule = Assert.Single(restored.Rules);
        Assert.Equal(targets, restoredRule.TargetsText);
        Assert.Equal((ushort)8000, Assert.Single(restoredRule.DestinationPorts).From);
        Assert.Equal((ushort)8100, Assert.Single(restoredRule.DestinationPorts).To);
        Assert.Equal([RouterNetwork.Tcp], restoredRule.Networks);
        Assert.Equal(["tls"], restoredRule.Protocols);
        Assert.True(restoredRule.Invert);
        Assert.Equal([first.Id, second.Id], restored.RuleSetSources.Select(source => source.Id));
        Assert.Equal("example.org", restored.RuleSetSources[0].InlineContent);
        Assert.False(state.IsDirty);
    }

    [Fact]
    public void Reset_restores_saved_declarative_LocalWarp_settings() {
        var state = new RouterEditorState();
        var localWarp = LocalWarpExitTarget.CreateDefault();
        localWarp.Protocols = [WarpScanProtocol.AmneziaWg, WarpScanProtocol.Masque];
        localWarp.SelectionMode = WarpPoolSelectionMode.Hybrid;
        localWarp.PoolSize = 4;
        localWarp.ReserveSize = 1;
        localWarp.BalanceMode = WarpLoadBalanceMode.RoundRobin;
        localWarp.EgressFilter = new WarpLocationFilter {
            Mode = WarpLocationFilterMode.AllowOnly, Codes = ["DE", "FI"]
        };
        var router = new RouterSettingsDto {
            Exits = [new RouterExit { Name = "Local WARP", Target = localWarp }]
        };
        state.MarkClean(router);

        localWarp.PoolSize = 6;
        localWarp.EgressFilter.Codes.Add("NL");
        router.Exits.Add(new RouterExit { Target = LocalWarpExitTarget.CreateDefault() });
        state.MarkDirty();
        Assert.True(state.IsDirty);

        var reset = state.Reset();

        Assert.False(state.IsDirty);
        Assert.Single(reset.Exits);
        var restored = Assert.IsType<LocalWarpExitTarget>(reset.Exits[0].Target);
        Assert.Equal(4, restored.PoolSize);
        Assert.Equal(["DE", "FI"], restored.EgressFilter.Codes);
        Assert.Equal(WarpPoolSelectionMode.Hybrid, restored.SelectionMode);
        Assert.Equal(WarpLoadBalanceMode.RoundRobin, restored.BalanceMode);
    }

    [Fact]
    public void Aggregate_seen_locations_sums_counts_and_preserves_null_minimum_rtt() {
        var aggregated = LocalWarpExitEditor.AggregateSeenLocations([
            new NodeWarpLocationCount("FRA", 3, 19),
            new NodeWarpLocationCount("fra", 4, 12),
            new NodeWarpLocationCount("HEL", 2, null),
            new NodeWarpLocationCount("hel", 1, null)
        ]);

        var frankfurt = Assert.Single(aggregated, item => item.Code == "FRA");
        Assert.Equal(7, frankfurt.Count);
        Assert.Equal(12, frankfurt.MinRttMilliseconds);
        var helsinki = Assert.Single(aggregated, item => item.Code == "HEL");
        Assert.Equal(3, helsinki.Count);
        Assert.Null(helsinki.MinRttMilliseconds);
    }

    [Fact]
    public void Local_warp_scan_all_selects_only_fresh_nodes() {
        var fresh = new NodeResponse
            { Id = "fresh", NodeId = Guid.NewGuid(), Name = "Fresh", RuntimeStatus = NodeRuntimeStatus.Fresh };
        var stale = new NodeResponse
            { Id = "stale", NodeId = Guid.NewGuid(), Name = "Stale", RuntimeStatus = NodeRuntimeStatus.Stale };
        var selected = LocalWarpExitEditor.SelectOnlineNodes([fresh, stale]);
        Assert.Single(selected);
        Assert.Equal(fresh.NodeId, selected[0].NodeId);
    }

    [Fact]
    public void Warp_location_filter_clears_codes_when_switched_to_any() {
        var filter = new WarpLocationFilter { Mode = WarpLocationFilterMode.Exclude, Codes = ["FRA", "DME"] };
        WarpLocationFilterEditor.SetMode(filter, WarpLocationFilterMode.Any);
        Assert.Empty(filter.Codes);
    }

    [Fact]
    public void Warp_location_autocomplete_ranks_seen_locations_before_catalog_matches() {
        var catalog = CloudflareColocationCatalog.Search("Frankfurt").First();
        var ordered = WarpLocationFilterEditor.RankSuggestions(["FRA"], [catalog.Code]);
        Assert.Equal("FRA", ordered[0]);
    }

    [Theory]
    [InlineData("zz", true)]
    [InlineData("ABCDE", true)]
    [InlineData("A", false)]
    [InlineData("A1", false)]
    [InlineData("ABCDEF", false)]
    public void Warp_location_filter_accepts_only_two_to_five_ascii_letters(string code, bool valid) {
        Assert.Equal(valid, WarpLocationFilterEditor.IsValidCode(code));
    }

    [Theory]
    [InlineData(0, 2, true, "BCA")]
    [InlineData(2, 0, true, "CAB")]
    [InlineData(0, 1, true, "BAC")]
    [InlineData(2, 1, true, "ACB")]
    [InlineData(-1, 0, false, "ABC")]
    [InlineData(3, 0, false, "ABC")]
    [InlineData(0, -1, false, "ABC")]
    [InlineData(0, 3, false, "ABC")]
    [InlineData(1, 1, false, "ABC")]
    public void Rule_reordering_preserves_other_rules(int from, int to, bool moved, string order) {
        List<RouterRule> rules = [new() { Name = "A" }, new() { Name = "B" }, new() { Name = "C" }];

        Assert.Equal(moved, RouterRulesTab.TryReorder(rules, from, to));
        Assert.Equal(order, string.Concat(rules.Select(rule => rule.Name)));
    }
}