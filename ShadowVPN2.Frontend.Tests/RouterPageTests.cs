using Microsoft.AspNetCore.Components;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Frontend.Components.Router;
using ShadowVPN2.Frontend.Pages;
using Xunit;

namespace ShadowVPN2.Frontend.Tests;

public sealed class RouterPageTests {
    [Fact]
    public void Admin_router_route_and_tabs_are_available() {
        var route = typeof(AdminRouter).GetCustomAttributes(typeof(RouteAttribute), true)
            .Cast<RouteAttribute>()
            .Single();

        Assert.Equal("/admin/router", route.Template);
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterRulesTab)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterExitsTab)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterGroupsTab)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterRuleSetsTab)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterSettingsTab)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterDrawer)));
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterRuleDrawer)));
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
        router.NodeDefaultRoutes[0].Route.Kind = RouterRouteKind.Exit;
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
    public void Reset_discards_discovered_WARP_exits_and_restores_saved_WARP_settings() {
        var state = new RouterEditorState();
        var nodeId = Guid.NewGuid();
        var accountId = Guid.NewGuid();
        var direct = new RouterExit { Name = "Direct", Target = new NodeExitTarget { NodeId = nodeId } };
        var wireGuard = new WarpWireGuardExitTarget {
            NodeId = nodeId, AccountId = accountId, EndpointAddress = "192.0.2.1", EndpointPort = 2408,
            Mtu = 1280, DetourExitId = direct.Id, AmneziaWg = new WarpAmneziaWgOptions { Jc = 4, S1 = 15 }
        };
        var masque = new WarpMasqueExitTarget {
            NodeId = nodeId, AccountId = accountId, EndpointAddress = "2001:db8::1", EndpointPort = 443,
            Mtu = 1400, HttpVersion = WarpMasqueHttpVersion.H2, ServerName = "warp.example"
        };
        var router = new RouterSettingsDto {
            Exits = [direct, new RouterExit { Target = wireGuard }, new RouterExit { Target = masque }]
        };
        state.MarkClean(router);

        wireGuard.EndpointPort = 443;
        wireGuard.DetourExitId = null;
        wireGuard.AmneziaWg!.Jc = 9;
        masque.EndpointAddress = "2001:db8::2";
        masque.HttpVersion = WarpMasqueHttpVersion.H3;
        masque.ServerName = "other.example";
        var newWireGuard = new RouterExit
            { Target = new WarpWireGuardExitTarget { AccountId = accountId, NodeId = nodeId } };
        var newMasque = new RouterExit { Target = new WarpMasqueExitTarget { AccountId = accountId, NodeId = nodeId } };
        router.Exits.Add(newWireGuard);
        router.Exits.Add(newMasque);
        state.MarkDirty();
        Assert.True(state.IsDirty);

        var reset = state.Reset();

        Assert.False(state.IsDirty);
        Assert.DoesNotContain(reset.Exits, exit => exit.Id == newWireGuard.Id || exit.Id == newMasque.Id);
        var restoredWireGuard = Assert.IsType<WarpWireGuardExitTarget>(reset.Exits[1].Target);
        Assert.Equal((nodeId, accountId, "192.0.2.1", 2408),
            (restoredWireGuard.NodeId, restoredWireGuard.AccountId, restoredWireGuard.EndpointAddress,
                restoredWireGuard.EndpointPort));
        Assert.Equal(1280, restoredWireGuard.Mtu);
        Assert.Equal(direct.Id, restoredWireGuard.DetourExitId);
        Assert.Equal(4u, Assert.IsType<WarpAmneziaWgOptions>(restoredWireGuard.AmneziaWg).Jc);
        var restoredMasque = Assert.IsType<WarpMasqueExitTarget>(reset.Exits[2].Target);
        Assert.Equal((nodeId, accountId, "2001:db8::1", 443),
            (restoredMasque.NodeId, restoredMasque.AccountId, restoredMasque.EndpointAddress,
                restoredMasque.EndpointPort));
        Assert.Equal(1400, restoredMasque.Mtu);
        Assert.Equal(WarpMasqueHttpVersion.H2, restoredMasque.HttpVersion);
        Assert.Equal("warp.example", restoredMasque.ServerName);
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