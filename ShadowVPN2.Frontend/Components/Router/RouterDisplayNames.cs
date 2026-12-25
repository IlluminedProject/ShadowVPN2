using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Frontend.Components.Router;

internal sealed class RouterDisplayNames {
    public static RouterDisplayNames Empty { get; } = new();

    public string Exit(RouterExit exit) {
        return !string.IsNullOrWhiteSpace(exit.Name)
            ? exit.Name
            : exit.Target switch {
                LocalDirectExitTarget => "Local direct",
                LocalWarpExitTarget => "Local WARP pool",
                ExternalProxyExitTarget target => string.IsNullOrWhiteSpace(target.Endpoint)
                    ? "External proxy"
                    : $"{target.Endpoint} ({target.Protocol})",
                _ => "Exit"
            };
    }

    public string Route(RouterRoute route, IReadOnlyList<RouterPolicy> policies) {
        return route.Kind switch {
            RouterRouteKind.Policy when policies.FirstOrDefault(policy => policy.Id == route.TargetId) is { } policy =>
                string.IsNullOrWhiteSpace(policy.Name) ? "Unnamed policy" : policy.Name,
            RouterRouteKind.Selector when !string.IsNullOrWhiteSpace(route.TargetSelector) =>
                $"Selector: {route.TargetSelector}",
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