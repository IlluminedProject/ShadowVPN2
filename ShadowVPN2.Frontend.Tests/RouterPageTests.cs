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
        Assert.True(typeof(IComponent).IsAssignableFrom(typeof(RouterExitsAndGroupsTab)));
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
    }
}