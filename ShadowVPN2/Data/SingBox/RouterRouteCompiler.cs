using System.Text.Json;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.SingBox.Models;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;

namespace ShadowVPN2.Data.SingBox;

public sealed class RouterRouteCompiler {
    public const string LocalTag = "router-local";
    public const string BlockTag = "router-block";
    public const string RelayInboundTag = "router-relay-in";
    public const string ProbeInboundTag = "router-probe-in";

    public RouterCompilation Compile(RouterConfiguration router, Guid localNodeId,
        IReadOnlyList<EntityClusterNode> nodes, string? relayUsername, string? relayPassword,
        int probePort, string processSecret, Func<string, string?> interfaceForAddress, string ruleSetDirectory) {
        var outbounds = new List<OutboundConfig>();
        var rules = new List<SingBoxRouteRule>();
        var runtimeSelectors = new List<SelectorOutboundConfig>();
        var selectors = new Dictionary<string, RouterSelectorDefinition>();
        var exitTags = new Dictionary<Guid, string>();
        var exitsByTag = new Dictionary<string, HashSet<Guid>>();
        var groups = router.Groups.ToDictionary(group => group.Id);
        var exits = router.Exits.ToDictionary(exit => exit.Id);
        var nodeById = nodes.ToDictionary(node => node.NodeId);
        if (!router.Enabled) return new RouterCompilation([], [], [], [], selectors, exitTags, [], null);
        var localNode = nodeById.GetValueOrDefault(localNodeId)
                        ?? throw new InvalidOperationException("Local cluster node is missing");
        if (string.IsNullOrWhiteSpace(relayUsername) || string.IsNullOrWhiteSpace(relayPassword))
            throw new InvalidOperationException("Router relay credentials are missing");
        outbounds.Add(new DirectOutboundConfig { Tag = LocalTag });
        outbounds.Add(new BlockOutboundConfig { Tag = BlockTag });
        var relayInbound = new SocksInboundConfig {
            Tag = RelayInboundTag, Listen = localNode.AwgMeshIp, ListenPort = router.RelayPort,
            Users = [new SocksUserConfig { Username = relayUsername, Password = relayPassword }]
        };
        var localInterface = interfaceForAddress(localNode.AwgMeshIp);
        if (nodes.Count > 1 && string.IsNullOrWhiteSpace(localInterface))
            throw new InvalidOperationException($"No mesh interface has address {localNode.AwgMeshIp}");

        var applicableRules = router.Rules.Where(rule => rule.Enabled && IsRuleApplicable(rule, localNodeId)).ToList();
        var effectiveDefault = router.NodeDefaultRoutes.FirstOrDefault(item => item.NodeId == localNodeId)?.Route
                               ?? router.DefaultRoute;
        var compiledUserRules = new List<SingBoxRouteRule>(applicableRules.Count);
        foreach (var rule in applicableRules) {
            var selectorTag = BuildRouteTarget(rule.Route, $"router-rule-{rule.Id:N}", rule.Id);
            var compiledRule = BuildRule(rule, selectorTag);
            var setTags = RuleSetTags(rule).ToList();
            compiledRule.RuleSet = setTags.Count == 0 ? null : setTags;
            compiledUserRules.Add(compiledRule);
        }

        var defaultTag = effectiveDefault.Kind switch {
            RouterRouteKind.Local => LocalTag,
            RouterRouteKind.Block => BlockTag,
            _ => BuildRouteTarget(effectiveDefault, "router-default", null)
        };

        var usedRuleSetIds = applicableRules
            .SelectMany(rule => rule.GeoIpRuleSetIds.Concat(rule.GeoSiteRuleSetIds).Concat(rule.CustomRuleSetIds))
            .ToHashSet();
        rules.Add(new SingBoxRouteRule { Inbound = [RelayInboundTag], Action = "route", Outbound = LocalTag });
        var probeTags = exitTags.Values
            .Where(tag => tag != LocalTag && tag != BlockTag)
            .Distinct()
            .Order(StringComparer.Ordinal)
            .ToList();
        var probeInbound = probeTags.Count == 0
            ? null
            : new SocksInboundConfig {
                Tag = ProbeInboundTag, Listen = "127.0.0.1", ListenPort = probePort,
                Users = probeTags.Select(tag => new SocksUserConfig { Username = tag, Password = processSecret })
                    .ToList()
            };
        foreach (var tag in probeTags) {
            rules.Add(new SingBoxRouteRule {
                Inbound = [ProbeInboundTag], AuthUser = [tag], Action = "route", Outbound = tag
            });
        }

        rules.Add(new SingBoxRouteRule { Action = "sniff" });
        rules.AddRange(compiledUserRules);

        var ruleSets = new List<RouterRuntimeRuleSet>();
        foreach (var ruleSet in router.RuleSets.Where(ruleSet => usedRuleSetIds.Contains(ruleSet.Id))) {
            var path = Path.Combine(ruleSetDirectory, ruleSet.Id.ToString("N") +
                                                      (ruleSet.Format == RouterRuleSetFormat.Binary
                                                          ? ".srs"
                                                          : ".json"));
            if (!IsValidRuleSet(path, ruleSet.Format))
                throw new FileNotFoundException($"Router rule-set cache is missing or invalid: {ruleSet.Name}", path);
            ruleSets.Add(new RouterRuntimeRuleSet($"router-ruleset-{ruleSet.Id:N}", ruleSet.Format, path));
        }

        outbounds.Sort((left, right) => {
            var leftOrder = left.Tag switch { "router-local" => 0, "router-block" => 1, _ => 2 };
            var rightOrder = right.Tag switch { "router-local" => 0, "router-block" => 1, _ => 2 };
            var order = leftOrder.CompareTo(rightOrder);
            return order != 0 ? order : StringComparer.Ordinal.Compare(left.Tag, right.Tag);
        });

        return new RouterCompilation(outbounds, rules,
            probeInbound == null ? [relayInbound] : [relayInbound, probeInbound], runtimeSelectors, selectors,
            exitTags, ruleSets, defaultTag);

        string AddDirect(string tag, LocalDirectExitTarget target) {
            if (outbounds.All(item => item.Tag != tag)) {
                outbounds.Add(new DirectOutboundConfig {
                    Tag = tag, Inet4BindAddress = target.Inet4BindAddress,
                    Inet6BindAddress = target.Inet6BindAddress, RoutingMark = target.RoutingMark
                });
            }

            return tag;
        }

        string AddExit(RouterExit exit) {
            string tag;
            if (exit.Target is LocalDirectExitTarget direct) tag = AddDirect($"router-exit-{exit.Id:N}", direct);
            else if (exit.Target is NodeExitTarget target && nodeById.TryGetValue(target.NodeId, out var node)) {
                if (node.NodeId == localNodeId) tag = LocalTag;
                else {
                    tag = $"router-exit-{exit.Id:N}";
                    var bindInterface = localInterface ?? interfaceForAddress(localNode.AwgMeshIp);
                    if (string.IsNullOrWhiteSpace(bindInterface))
                        throw new InvalidOperationException($"No mesh interface has address {localNode.AwgMeshIp}");
                    if (outbounds.All(item => item.Tag != tag)) {
                        outbounds.Add(new SocksOutboundConfig {
                            Tag = tag, Server = node.AwgMeshIp, ServerPort = router.RelayPort,
                            Username = relayUsername, Password = relayPassword, BindInterface = bindInterface
                        });
                    }
                }
            }
            else throw new InvalidOperationException($"Router exit {exit.Name} references an unavailable node");

            exitTags[exit.Id] = tag;
            if (!exitsByTag.TryGetValue(tag, out var ids)) exitsByTag[tag] = ids = [];
            ids.Add(exit.Id);
            return tag;
        }

        string BuildRouteTarget(RouterRoute route, string selectorTag, Guid? ruleId) {
            if (route.Kind == RouterRouteKind.Local) return LocalTag;
            if (route.Kind == RouterRouteKind.Block) return BlockTag;
            var targetExits = route.Kind == RouterRouteKind.Exit
                ? [GetExit(route.TargetId!.Value)]
                : GetGroup(route.TargetId!.Value).ExitIds.Select(GetExit).ToList();
            var targetGroup = route.Kind == RouterRouteKind.Group ? GetGroup(route.TargetId!.Value) : null;
            var candidateExitIds = targetExits.Select(exit => exit.Id).ToList();
            var candidates = targetExits.Select(AddExit).Distinct().ToList();
            var fallbackGroup = route.FailureAction == RouterFailureAction.BackupGroup
                ? GetGroup(route.BackupGroupId!.Value)
                : null;
            var fallback = route.FailureAction switch {
                RouterFailureAction.Local => [LocalTag],
                RouterFailureAction.BackupGroup => fallbackGroup!.ExitIds.Select(GetExit)
                    .Select(AddExit).Distinct().ToList(),
                _ => new List<string>()
            };
            var all = candidates.Concat(fallback).Append(BlockTag).Distinct().ToList();
            runtimeSelectors.Add(new SelectorOutboundConfig
                { Tag = selectorTag, Outbounds = all, Default = candidates.FirstOrDefault() ?? BlockTag });
            var exitGroups = targetGroup?.ExitIds.ToDictionary(id => exitTags[id], _ => targetGroup.Id.ToString("N"))
                             ?? new Dictionary<string, string>();
            if (route.Kind == RouterRouteKind.Exit) {
                foreach (var group in groups.Values.Where(group => group.ExitIds.Contains(route.TargetId!.Value)))
                    exitGroups[exitTags[route.TargetId!.Value]] = group.Id.ToString("N");
            }

            if (fallbackGroup != null) {
                foreach (var id in fallbackGroup.ExitIds) exitGroups[exitTags[id]] = fallbackGroup.Id.ToString("N");
            }

            var outboundExitIds = exitsByTag.ToDictionary(entry => entry.Key,
                entry => (IReadOnlyList<Guid>)entry.Value.ToList());
            var candidateIds = candidates.SelectMany(tag => outboundExitIds.GetValueOrDefault(tag) ?? []).Distinct()
                .ToList();
            selectors[selectorTag] = new RouterSelectorDefinition(ruleId, selectorTag, candidates,
                candidateIds, fallback, route.FailureAction, targetGroup, fallbackGroup, exitGroups, outboundExitIds);
            return selectorTag;
        }

        RouterExit GetExit(Guid id) {
            return exits.TryGetValue(id, out var exit)
                ? exit
                : throw new InvalidOperationException($"Router route references missing exit {id}");
        }

        RouterGroup GetGroup(Guid id) {
            return groups.TryGetValue(id, out var group)
                ? group
                : throw new InvalidOperationException($"Router route references missing group {id}");
        }
    }

    private static bool IsValidRuleSet(string path, RouterRuleSetFormat format) {
        if (!File.Exists(path)) return false;
        try {
            if (format == RouterRuleSetFormat.Binary) {
                Span<byte> signature = stackalloc byte[3];
                using var stream = File.OpenRead(path);
                return stream.Length > 3 && stream.Read(signature) == 3 && signature.SequenceEqual("SRS"u8);
            }

            using var document = JsonDocument.Parse(File.ReadAllBytes(path));
            return document.RootElement.ValueKind == JsonValueKind.Object &&
                   document.RootElement.TryGetProperty("version", out var version) && version.TryGetInt32(out var v) &&
                   v > 0 &&
                   document.RootElement.TryGetProperty("rules", out var rules) &&
                   rules.ValueKind == JsonValueKind.Array &&
                   rules.EnumerateArray().All(rule => rule.ValueKind == JsonValueKind.Object);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException) {
            return false;
        }
    }

    private static SingBoxRouteRule BuildRule(RouterRule rule, string outbound) {
        return new SingBoxRouteRule {
            Domain = rule.Domains.Count == 0 ? null : rule.Domains,
            DomainSuffix = rule.DomainSuffixes.Count == 0 ? null : rule.DomainSuffixes,
            IpCidr = rule.DestinationCidrs.Count == 0 ? null : rule.DestinationCidrs,
            PortRange = rule.DestinationPorts.Count == 0
                ? null
                : rule.DestinationPorts.Select(range => range.From == range.To
                    ? range.From.ToString()
                    : $"{range.From}:{range.To}").ToList(),
            Network = rule.Networks.Count == 0
                ? null
                : rule.Networks.Select(network => network.ToString().ToLowerInvariant()).ToList(),
            Action = "route", Outbound = outbound
        };
    }

    private static IEnumerable<string> RuleSetTags(RouterRule rule) {
        return rule.GeoIpRuleSetIds.Concat(rule.GeoSiteRuleSetIds).Concat(rule.CustomRuleSetIds).Distinct()
            .Select(id => $"router-ruleset-{id:N}");
    }

    internal static bool IsRuleApplicable(RouterRule rule, Guid localNodeId) {
        return rule.NodeScope switch {
            RouterRuleNodeScope.All => true,
            RouterRuleNodeScope.Include => rule.NodeIds.Contains(localNodeId),
            RouterRuleNodeScope.Exclude => !rule.NodeIds.Contains(localNodeId),
            _ => false
        };
    }
}