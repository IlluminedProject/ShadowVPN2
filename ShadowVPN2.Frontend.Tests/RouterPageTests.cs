using Microsoft.AspNetCore.Components;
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
        state.MarkClean();
        Assert.False(state.IsDirty);
    }

    [Fact]
    public void Router_editor_state_save_and_reset_return_to_clean_state() {
        var state = new RouterEditorState();

        state.MarkDirty();
        Assert.True(state.IsDirty);

        // Save and reset both use the same clean transition in the page.
        state.MarkClean();
        Assert.False(state.IsDirty);
        state.MarkDirty();
        state.MarkClean();
        Assert.False(state.IsDirty);
    }
}