using ShadowVPN2.Contracts.Nodes;
using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Frontend.Components.Router;

internal sealed class RouterDisplayNames(
    IReadOnlyList<NodeResponse> nodes,
    IReadOnlyList<ExternalProxySummaryResponse> proxies) {
    public static RouterDisplayNames Empty { get; } = new([], []);
    public IReadOnlyList<ExternalProxySummaryResponse> Proxies { get; } = proxies;

    public string? ExternalProxy(Guid id) {
        return Proxies.FirstOrDefault(proxy => proxy.Id == id) is { } proxy
            ? $"{proxy.Name} ({proxy.Protocol})"
            : null;
    }

    public string Exit(RouterExit exit) {
        return !string.IsNullOrWhiteSpace(exit.Name)
            ? exit.Name
            : exit.Target switch {
                LocalDirectExitTarget => "Local direct",
                LocalWarpExitTarget => "Local WARP pool",
                ExternalProxyExitTarget target => ExternalProxy(target.ExternalProxyId) ?? "External proxy",
                NodeExitTarget target => nodes.FirstOrDefault(node => node.NodeId == target.NodeId)?.Name ??
                                         "No node selected",
                _ => "Exit"
            };
    }

    public string Group(RouterGroup group, IReadOnlyList<RouterExit> exits) {
        if (!string.IsNullOrWhiteSpace(group.Name)) return group.Name;
        var members = string.Join(", ", group.ExitIds
            .Select(id => exits.FirstOrDefault(exit => exit.Id == id)).OfType<RouterExit>().Select(Exit));
        return members.Length == 0 ? "Group" : $"Group ({members})";
    }

    public string Route(RouterRoute route, IReadOnlyList<RouterExit> exits, IReadOnlyList<RouterGroup> groups) {
        return route.Kind switch {
            RouterRouteKind.Exit when exits.FirstOrDefault(exit => exit.Id == route.TargetId) is { } exit => Exit(exit),
            RouterRouteKind.Group when groups.FirstOrDefault(group => group.Id == route.TargetId) is { } group => Group(
                group, exits),
            _ => route.Kind.ToString()
        };
    }

    public static string Rule(RouterRule rule) {
        if (!string.IsNullOrWhiteSpace(rule.Name)) return rule.Name;
        foreach (var raw in rule.TargetsText.AsSpan().EnumerateLines()) {
            var comment = raw.IndexOf('#');
            var target = (comment < 0 ? raw : raw[..comment]).Trim();
            if (!target.IsEmpty) return target.ToString();
        }

        return $"{rule.Route.Kind} rule";
    }
}