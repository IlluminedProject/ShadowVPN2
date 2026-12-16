using System.Text.Json;
using System.Text.Json.Nodes;
using ShadowVPN2.Data.SingBox.Models;

namespace ShadowVPN2.Data.SingBox;

public static class SingBoxRuntimeDiff {
    public static async Task<bool> ApplyRuntimeInboundChangesAsync(IReadOnlyList<InboundConfig> candidate,
        IReadOnlyList<InboundConfig> applied,
        Func<string, IReadOnlyList<RuntimeUserDto>, CancellationToken, Task> replaceUsers,
        CancellationToken ct) {
        var appliedInbounds = applied.ToDictionary(inbound => inbound.Tag, inbound => inbound);
        foreach (var inbound in candidate) {
            if (!appliedInbounds.TryGetValue(inbound.Tag, out var previous) ||
                JsonSerializer.Serialize(previous, SingBoxService.SerializerOptions) ==
                JsonSerializer.Serialize(inbound, SingBoxService.SerializerOptions)) continue;
            if (inbound is not IRuntimeManagedInbound runtimeInbound ||
                !IsRuntimeManagedInboundChange(previous, inbound)) return false;
            await replaceUsers(inbound.Tag, runtimeInbound.RuntimeUsers, ct);
        }

        return true;
    }

    public static bool IsRuntimeManagedInboundChange(InboundConfig applied, InboundConfig candidate) {
        if (applied is not IRuntimeManagedConfig appliedRuntime ||
            candidate is not IRuntimeManagedConfig candidateRuntime ||
            !appliedRuntime.RuntimeManagedProperties.SetEquals(candidateRuntime.RuntimeManagedProperties)) return false;

        var left = JsonSerializer.SerializeToNode(applied, SingBoxService.SerializerOptions)!;
        var right = JsonSerializer.SerializeToNode(candidate, SingBoxService.SerializerOptions)!;
        foreach (var property in appliedRuntime.RuntimeManagedProperties) {
            (left as JsonObject)?.Remove(property);
            (right as JsonObject)?.Remove(property);
        }

        return JsonNode.DeepEquals(left, right);
    }

    public static bool IsRuntimeOnlyChange(SingBoxConfig applied, SingBoxConfig candidate) {
        var left = JsonSerializer.SerializeToNode(applied, SingBoxService.SerializerOptions)!;
        var right = JsonSerializer.SerializeToNode(candidate, SingBoxService.SerializerOptions)!;
        if (JsonNode.DeepEquals(left, right)) return false;
        Normalize(left, applied);
        Normalize(right, candidate);
        NormalizeRuntimeExits(left, right);
        return JsonNode.DeepEquals(left, right);
    }

    private static void Normalize(JsonNode json, SingBoxConfig config) {
        NormalizeSections(json["inbounds"]!.AsArray(), config.Inbounds);
        NormalizeSections(json["endpoints"]!.AsArray(), config.Endpoints);
        if (config.Route != null && json["route"] is JsonObject route) {
            route.Remove("rules");
            route.Remove("final");
            route.Remove("rule_set");
        }
    }

    private static void NormalizeRuntimeExits(JsonNode left, JsonNode right) {
        RemoveRouterExitNodes(left["outbounds"]!.AsArray());
        RemoveRouterExitNodes(right["outbounds"]!.AsArray());
        RemoveRouterExitNodes(left["endpoints"]!.AsArray(), userspaceOnly: true);
        RemoveRouterExitNodes(right["endpoints"]!.AsArray(), userspaceOnly: true);
    }

    private static void RemoveRouterExitNodes(JsonArray nodes, bool userspaceOnly = false) {
        for (var index = nodes.Count - 1; index >= 0; index--) {
            if (nodes[index] is not JsonObject item ||
                item["tag"]?.GetValue<string>() is not { } tag ||
                !RouterRouteCompiler.IsRuntimeExitTag(tag) ||
                (userspaceOnly && item["system"]?.GetValue<bool>() != false)) continue;
            nodes.RemoveAt(index);
        }
    }

    private static void NormalizeSections<T>(JsonArray nodes, IReadOnlyList<T> sections) {
        for (var index = 0; index < sections.Count; index++) {
            if (sections[index] is not IRuntimeManagedConfig runtime) continue;
            foreach (var property in runtime.RuntimeManagedProperties)
                nodes[index]!.AsObject().Remove(property);
        }
    }
}