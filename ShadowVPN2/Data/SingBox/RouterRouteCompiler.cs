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
    public const string RuntimeExitTagPrefix = "router-exit-";

    internal static bool IsRuntimeExitTag(string tag) {
        return tag.StartsWith(RuntimeExitTagPrefix, StringComparison.Ordinal);
    }

    public RouterCompilation Compile(RouterConfiguration router, Guid localNodeId,
        IReadOnlyList<EntityClusterNode> nodes, IReadOnlyDictionary<Guid, EntityWarpAccount> warpAccounts,
        IReadOnlyDictionary<Guid, EntityExternalProxy> externalProxies, NodeWarpState? localWarpState,
        string? relayUsername, string? relayPassword,
        int probePort, string processSecret, Func<string, string?> interfaceForAddress, string ruleSetDirectory) {
        var outbounds = new List<OutboundConfig>();
        var endpoints = new List<EndpointConfig>();
        var rules = new List<SingBoxRouteRule>();
        var runtimeSelectors = new List<SelectorOutboundConfig>();
        var selectors = new Dictionary<string, RouterSelectorDefinition>();
        var exitTags = new Dictionary<Guid, string>();
        var exitsByTag = new Dictionary<string, HashSet<Guid>>();
        var groups = router.Groups.ToDictionary(group => group.Id);
        var exits = router.Exits.ToDictionary(exit => exit.Id);
        var nodeById = nodes.ToDictionary(node => node.NodeId);
        var ownerRelayRoutes = new Dictionary<string, string>(StringComparer.Ordinal);

        if (!router.Enabled) return new RouterCompilation([], [], [], [], [], selectors, exitTags, []);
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

        foreach (var exit in router.Exits) {
            if (exit.Target is ExternalProxyExitTarget)
                AddExit(exit);
        }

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
        foreach (var (username, outbound) in ownerRelayRoutes.OrderBy(item => item.Key, StringComparer.Ordinal)) {
            relayInbound.Users.Add(new SocksUserConfig { Username = username, Password = relayPassword });
            rules.Add(new SingBoxRouteRule {
                Inbound = [RelayInboundTag], AuthUser = [username], Action = "route", Outbound = outbound
            });
        }

        rules.Add(new SingBoxRouteRule { Inbound = [RelayInboundTag], Action = "route", Outbound = LocalTag });
        var probeTags = exitTags.Values
            .Where(tag => tag != LocalTag && tag != BlockTag)
            .Distinct()
            .Order(StringComparer.Ordinal)
            .ToList();
        var probeInbound = new SocksInboundConfig {
            Tag = ProbeInboundTag, Listen = "127.0.0.1", ListenPort = probePort,
            Users = [new SocksUserConfig { Username = "router-probe-sentinel", Password = processSecret }]
        };
        probeInbound.Users.AddRange(probeTags.Select(tag =>
            new SocksUserConfig { Username = tag, Password = processSecret }));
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

        return new RouterCompilation(outbounds, endpoints, rules,
            [relayInbound, probeInbound], runtimeSelectors, selectors,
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
            if (exit.Target is LocalDirectExitTarget direct)
                tag = AddDirect($"{RuntimeExitTagPrefix}{exit.Id:N}", direct);
            else if (exit.Target is LocalWarpExitTarget localWarp) tag = AddLocalWarp(exit, localWarp);
            else if (exit.Target is ExternalProxyExitTarget external) tag = AddExternal(exit, external);
            else if (exit.Target is NodeExitTarget target && nodeById.TryGetValue(target.NodeId, out var node)) {
                tag = node.NodeId == localNodeId
                    ? LocalTag
                    : AddRemoteRelay(exit, node, relayUsername);
            }
            else tag = BlockTag;

            exitTags[exit.Id] = tag;
            if (!exitsByTag.TryGetValue(tag, out var ids)) exitsByTag[tag] = ids = [];
            ids.Add(exit.Id);
            return tag;
        }

        string AddExternal(RouterExit exit, ExternalProxyExitTarget target) {
            if (!externalProxies.TryGetValue(target.ExternalProxyId, out var proxy)) return BlockTag;

            var tag = $"{RuntimeExitTagPrefix}{exit.Id:N}";
            if (IsExternalOwner(target, localNodeId)) {
                EnsureExternalOwner(exit, proxy);
                return tag;
            }

            var owners = nodes.Where(node => node.NodeId != localNodeId && !node.SiteOnly &&
                                             IsExternalOwner(target, node.NodeId))
                .OrderBy(node => node.NodeId)
                .ToList();
            if (owners.Count == 0) return BlockTag;

            var bindInterface = localInterface ?? interfaceForAddress(localNode.AwgMeshIp);
            if (string.IsNullOrWhiteSpace(bindInterface))
                throw new InvalidOperationException($"No mesh interface has address {localNode.AwgMeshIp}");

            var remoteTags = new List<string>(owners.Count);
            for (var index = 0; index < owners.Count; index++) {
                var owner = owners[index];
                var remoteTag = owners.Count == 1 ? tag : $"{tag}-n-{owner.NodeId:N}";
                remoteTags.Add(remoteTag);
                if (outbounds.All(item => item.Tag != remoteTag)) {
                    outbounds.Add(new SocksOutboundConfig {
                        Tag = remoteTag, Server = owner.AwgMeshIp, ServerPort = router.RelayPort,
                        Username = $"ext-{exit.Id:N}", Password = relayPassword, BindInterface = bindInterface,
                        Network = ["tcp", "udp"]
                    });
                }
            }

            if (remoteTags.Count > 1 && outbounds.All(item => item.Tag != tag)) {
                outbounds.Add(new UrlTestOutboundConfig {
                    Tag = tag, Outbounds = remoteTags, Url = router.DefaultProbeUrl,
                    Interval = "30s", Mode = "least_test", Tolerance = 50
                });
            }

            return tag;
        }

        void EnsureExternalOwner(RouterExit exit, EntityExternalProxy proxy) {
            var tag = $"{RuntimeExitTagPrefix}{exit.Id:N}";
            if (outbounds.All(item => item.Tag != tag))
                outbounds.Add(new RawExternalOutboundConfig { Tag = tag, RawJson = proxy.OutboundJson });
            ownerRelayRoutes[$"ext-{exit.Id:N}"] = tag;
        }

        bool IsExternalOwner(ExternalProxyExitTarget target, Guid nodeId) {
            var node = nodeById.GetValueOrDefault(nodeId);
            if (node == null || node.SiteOnly) return false;
            return target.NodeScope switch {
                RouterRuleNodeScope.All => true,
                RouterRuleNodeScope.Include => target.NodeIds.Contains(nodeId),
                RouterRuleNodeScope.Exclude => !target.NodeIds.Contains(nodeId),
                _ => false
            };
        }

        string AddRemoteRelay(RouterExit exit, EntityClusterNode node, string username) {
            var tag = $"{RuntimeExitTagPrefix}{exit.Id:N}";

            var bindInterface = localInterface ?? interfaceForAddress(localNode.AwgMeshIp);
            if (string.IsNullOrWhiteSpace(bindInterface))
                throw new InvalidOperationException($"No mesh interface has address {localNode.AwgMeshIp}");
            if (outbounds.All(item => item.Tag != tag)) {
                outbounds.Add(new SocksOutboundConfig {
                    Tag = tag, Server = node.AwgMeshIp, ServerPort = router.RelayPort,
                    Username = username, Password = relayPassword, BindInterface = bindInterface,
                    Network = ["tcp", "udp"]
                });
            }

            return tag;
        }

        string AddLocalWarp(RouterExit exit, LocalWarpExitTarget target) {
            var tag = $"{RuntimeExitTagPrefix}{exit.Id:N}";

            if (exitTags.TryGetValue(exit.Id, out var existingTag)) return existingTag;

            var slotTags = new List<string>();
            var slots = localWarpState?.ActivePool ?? [];
            for (var index = 0; index < slots.Count; index++) {
                var slot = slots[index];
                if (!warpAccounts.TryGetValue(slot.AccountId, out var account)) continue;
                var slotTag = $"{tag}-s{index}";
                switch (slot.Protocol) {
                    case WarpScanProtocol.WireGuard:
                    case WarpScanProtocol.AmneziaWg:
                        if (!account.HasWireGuard) continue;
                        var awg = slot.Protocol == WarpScanProtocol.AmneziaWg ? slot.AmneziaWg : null;
                        endpoints.Add(new WireGuardEndpointConfig {
                            Tag = slotTag, System = false,
                            Address = WarpAddresses(account.WireGuardIpv4, account.WireGuardIpv6),
                            PrivateKey = account.WireGuardPrivateKey!,
                            Peers = [
                                new WireGuardPeer {
                                    Address = slot.EndpointAddress, Port = slot.EndpointPort,
                                    PublicKey = account.WireGuardPeerPublicKey!,
                                    AllowedIps = ["0.0.0.0/0", "::/0"],
                                    PersistentKeepaliveInterval = 25,
                                    Reserved = account.WireGuardReserved?.Select(value => (int)value).ToArray()
                                }
                            ],
                            BindInterface = localNode.Warp?.BindInterface,
                            Jc = awg?.Jc, Jmin = awg?.Jmin, Jmax = awg?.Jmax,
                            S1 = awg?.S1, S2 = awg?.S2, S3 = awg?.S3, S4 = awg?.S4,
                            H1 = awg?.H1, H2 = awg?.H2, H3 = awg?.H3, H4 = awg?.H4,
                            I1 = awg?.I1, I2 = awg?.I2, I3 = awg?.I3, I4 = awg?.I4, I5 = awg?.I5,
                            HeaderProtectionKey = awg?.HeaderProtectionKey,
                            RandomTrailers = awg?.RandomTrailers, DisableCookies = awg?.DisableCookies
                        });
                        slotTags.Add(slotTag);
                        break;
                    case WarpScanProtocol.Masque:
                    case WarpScanProtocol.MasqueH2:
                        if (!account.HasMasque || string.IsNullOrWhiteSpace(slot.ServerName)) continue;
                        outbounds.Add(new MasqueOutboundConfig {
                            Tag = slotTag, Server = slot.EndpointAddress, ServerPort = slot.EndpointPort,
                            Profile = "cloudflare", VHttp = slot.Protocol == WarpScanProtocol.Masque ? "h3" : "h2",
                            PrivateKey = account.MasquePrivateKey!, PublicKey = account.MasquePeerPublicKey!,
                            Ip = account.MasqueIpv4, Ipv6 = account.MasqueIpv6,
                            Tls = new ClientTlsConfig { Enabled = true, ServerName = slot.ServerName },
                            BindInterface = localNode.Warp?.BindInterface,
                        });
                        slotTags.Add(slotTag);
                        break;
                }
            }

            if (slotTags.Count == 0) return BlockTag;
            if (slotTags.Count == 1) return slotTags[0];

            var pool = Math.Min(localNode.Warp?.PoolSize ?? target.PoolSize, slotTags.Count);
            var balanceMode = target.BalanceMode;
            var urlTest = new UrlTestOutboundConfig {
                Tag = tag, Outbounds = slotTags, Url = router.DefaultProbeUrl, Interval = "30s"
            };
            switch (balanceMode) {
                case WarpLoadBalanceMode.Sticky:
                    urlTest.Mode = "round_robin";
                    urlTest.Balancer = new UrlTestBalancerConfig {
                        Pool = pool, PoolTolerance = 0, StickyHash = ["source_ip", "domain"]
                    };
                    break;
                case WarpLoadBalanceMode.RoundRobin:
                    urlTest.Mode = "round_robin";
                    urlTest.Balancer = new UrlTestBalancerConfig {
                        Pool = pool, PoolTolerance = 0, StickyHash = ["none"]
                    };
                    break;
                case WarpLoadBalanceMode.Failover:
                    urlTest.Mode = "failover";
                    break;
                case WarpLoadBalanceMode.LowestLatency:
                    urlTest.Mode = "least_test";
                    urlTest.Tolerance = 50;
                    break;
                default:
                    throw new InvalidOperationException($"Unsupported WARP balance mode {target.BalanceMode}");
            }

            outbounds.Add(urlTest);
            return tag;
        }

        static List<string> WarpAddresses(string? ipv4, string? ipv6) {
            var addresses = new List<string>(2);
            if (!string.IsNullOrWhiteSpace(ipv4))
                addresses.Add(ipv4.Contains('/') ? ipv4 : ipv4 + "/32");
            if (!string.IsNullOrWhiteSpace(ipv6))
                addresses.Add(ipv6.Contains('/') ? ipv6 : ipv6 + "/128");
            return addresses;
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
            var exitGroups = targetGroup?.ExitIds.GroupBy(id => exitTags[id])
                                 .ToDictionary(group => group.Key, _ => targetGroup.Id.ToString("N"),
                                     StringComparer.Ordinal)
                             ?? new Dictionary<string, string>(StringComparer.Ordinal);
            if (route.Kind == RouterRouteKind.Exit) {
                foreach (var group in groups.Values.Where(group => group.ExitIds.Contains(route.TargetId!.Value)))
                    exitGroups[exitTags[route.TargetId!.Value]] = group.Id.ToString("N");
            }

            if (fallbackGroup != null) {
                foreach (var id in fallbackGroup.ExitIds) exitGroups[exitTags[id]] = fallbackGroup.Id.ToString("N");
            }

            var outboundExitIds = exitsByTag.GroupBy(entry => entry.Key)
                .ToDictionary(group => group.Key,
                    group => (IReadOnlyList<Guid>)group.SelectMany(entry => entry.Value).Distinct().ToList(),
                    StringComparer.Ordinal);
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
            DomainKeyword = rule.DomainKeywords.Count == 0 ? null : rule.DomainKeywords,
            DomainRegex = rule.DomainRegexes.Count == 0 ? null : rule.DomainRegexes,
            Protocol = rule.Protocols.Count == 0 ? null : rule.Protocols,
            Inbound = rule.InboundTags.Count == 0 ? null : rule.InboundTags,
            AuthUser = rule.AuthUsers.Count == 0 ? null : rule.AuthUsers,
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