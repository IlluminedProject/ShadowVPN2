using Newtonsoft.Json.Linq;
using Raven.Client.Documents.Session;
using ShadowVPN2.Entities;
using ShadowVPN2.Infrastructure.RavenDb.Migrations;

namespace ShadowVPN2.Data.Migrations;

public sealed class RouterPolicyMigration : IRavenMigration {
    public int Version {
        get => 6;
    }

    public string Description {
        get => "Replace legacy router groups and exits with policies and selectors";
    }

    public async Task ApplyAsync(IAsyncDocumentSession session, CancellationToken cancellationToken) {
        var document = await session.LoadAsync<JObject>(EntityGlobalConfiguration.ConfigurationDocumentId,
            cancellationToken);
        if (document is null) return;
        Transform(document);
    }

    public static void Transform(JObject document) {
        if (document["Router"] is not JObject router) return;

        var policies = router["Policies"] as JArray ?? [];
        var groups = router["Groups"] as JArray ?? [];
        var nodeExitIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var exit in router["Exits"]?.OfType<JObject>() ?? []) {
            var target = exit["Target"] as JObject;
            if (target is null || (string?)target["$type"] is not { } type ||
                !type.Contains("NodeExitTarget", StringComparison.Ordinal)) continue;
            var exitId = (string?)exit["Id"];
            var nodeId = (string?)target["NodeId"];
            if (Guid.TryParse(exitId, out _) && Guid.TryParse(nodeId, out _)) nodeExitIds[exitId!] = nodeId!;
        }

        foreach (var group in groups.OfType<JObject>()) {
            var id = (string?)group["Id"];
            if (!Guid.TryParse(id, out _)) continue;
            var include = new JArray();
            foreach (var exitIdToken in group["ExitIds"]?.Values<string>() ?? []) {
                if (!Guid.TryParse(exitIdToken, out var exitId)) continue;
                include.Add(nodeExitIds.TryGetValue(exitIdToken!, out var nodeId)
                    ? $"node:{Guid.Parse(nodeId):D}"
                    : $"exit:{exitId:D}");
            }

            policies.Add(new JObject {
                ["Id"] = id,
                ["Name"] = (string?)group["Name"] ?? "Migrated policy",
                ["Tiers"] = new JArray(new JObject {
                    ["Include"] = include,
                    ["Exclude"] = new JArray(),
                    ["Mode"] = "UrlTest",
                    ["MeshStrategy"] = "LocalFirst"
                }),
                ["Fallback"] = "Block",
                ["ProbeUrlOverride"] = group["ProbeUrl"]?.DeepClone(),
                ["ProbeIntervalSeconds"] = group["ProbeIntervalSeconds"]?.DeepClone() ?? new JValue(30),
                ["ProbeTimeoutMs"] = group["ProbeTimeoutMilliseconds"]?.DeepClone() ?? new JValue(5000),
                ["SwitchToleranceMs"] = group["SwitchToleranceMilliseconds"]?.DeepClone() ?? new JValue(50),
                ["FailThreshold"] = 2,
                ["RecoverThreshold"] = 2,
                ["ReactiveFailover"] = true
            });
        }

        router["Policies"] = policies;
        router.Remove("Groups");

        if (router["Exits"] is JArray exits) {
            for (var index = exits.Count - 1; index >= 0; index--) {
                if (exits[index] is JObject exit && Guid.TryParse((string?)exit["Id"], out var exitId) &&
                    nodeExitIds.ContainsKey(exitId.ToString()))
                    exits.RemoveAt(index);
            }
        }

        var routes = router.SelectTokens("Rules[*].Route")
            .Concat(router.SelectTokens("NodeDefaultRoutes[*].Route"))
            .Concat(router["DefaultRoute"] is { } defaultRoute ? [defaultRoute] : []);
        foreach (var route in routes.OfType<JObject>()) {
            var kind = (string?)route["Kind"];
            var targetId = (string?)route["TargetId"];
            if (kind == "Exit" && Guid.TryParse(targetId, out var exitId)) {
                route["Kind"] = "Selector";
                route["TargetSelector"] = nodeExitIds.TryGetValue(targetId!, out var nodeId)
                    ? $"node:{Guid.Parse(nodeId):D}"
                    : $"exit:{exitId:D}";
                route.Remove("TargetId");
            }
            else if (kind == "Group") route["Kind"] = "Policy";

            route.Remove("FailureAction");
            route.Remove("BackupGroupId");
        }
    }
}