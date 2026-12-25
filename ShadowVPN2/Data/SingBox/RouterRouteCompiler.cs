using System.Security.Cryptography;
using System.Text;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.SingBox.Models;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;

namespace ShadowVPN2.Data.SingBox;

public sealed class RouterRouteCompiler {
    public const string LocalTag = "router-local";
    public const string BlockTag = "router-block";
    public const string RelayInboundTag = "router-relay-in";
    public const string RuntimeExitTagPrefix = "router-exit-";
    public const string RuntimeNodeTagPrefix = "router-node-";

    internal static bool IsRuntimeExitTag(string tag) {
        return tag.StartsWith(RuntimeExitTagPrefix, StringComparison.Ordinal) ||
               tag.StartsWith(RuntimeNodeTagPrefix, StringComparison.Ordinal);
    }

    public RouterCompilation Compile(RouterConfiguration router, Guid localNodeId,
        IReadOnlyList<EntityClusterNode> nodes, IReadOnlyDictionary<Guid, EntityWarpAccount> warpAccounts,
        NodeWarpState? localWarpState, string? relayUsername, string? relayPassword,
        Func<string, string?> interfaceForAddress, IReadOnlyList<RouterRuntimeRuleSet> ruleSets) {
        return Compile(router, localNodeId, nodes, warpAccounts, localWarpState, relayUsername, relayPassword,
            interfaceForAddress, ruleSets, ParseApplicableRules(router, localNodeId));
    }

    internal RouterCompilation Compile(RouterConfiguration router, Guid localNodeId,
        IReadOnlyList<EntityClusterNode> nodes, IReadOnlyDictionary<Guid, EntityWarpAccount> warpAccounts,
        NodeWarpState? localWarpState, string? relayUsername, string? relayPassword,
        Func<string, string?> interfaceForAddress, IReadOnlyList<RouterRuntimeRuleSet> ruleSets,
        IReadOnlyList<(RouterRule Rule, RouterRuleTargetParseResult Targets)> applicableRules) {
        if (!router.Enabled) return new RouterCompilation([], [], [], [], [], new Dictionary<Guid, string>(), []);
        var nodeById = nodes.ToDictionary(node => node.NodeId);
        if (!nodeById.TryGetValue(localNodeId, out var localNode))
            throw new InvalidOperationException("Local cluster node is missing");
        if (string.IsNullOrWhiteSpace(relayUsername) || string.IsNullOrWhiteSpace(relayPassword))
            throw new InvalidOperationException("Router relay credentials are missing");

        var outbounds = new List<OutboundConfig> {
            new DirectOutboundConfig { Tag = LocalTag }, new BlockOutboundConfig { Tag = BlockTag }
        };
        var endpoints = new List<EndpointConfig>();
        var rules = new List<SingBoxRouteRule>();
        var failovers = new List<FailoverOutboundConfig>();
        var exitTags = new Dictionary<Guid, string>();
        var displays = new Dictionary<string, RouterOutboundDisplay>(StringComparer.Ordinal);
        var targets = new List<RouterFailoverTarget>();
        var relay = new SocksInboundConfig {
            Tag = RelayInboundTag, Listen = localNode.AwgMeshIp, ListenPort = router.RelayPort,
            // Users are added only with an exact owner/mesh mapping below; unknown users are rejected by SOCKS.
            Users = []
        };
        var localInterface = interfaceForAddress(localNode.AwgMeshIp);
        if (nodes.Count > 1 && string.IsNullOrWhiteSpace(localInterface))
            throw new InvalidOperationException($"No mesh interface has address {localNode.AwgMeshIp}");

        var settings = new RouterSettingsDto {
            Enabled = router.Enabled, RelayPort = router.RelayPort, DefaultProbeUrl = router.DefaultProbeUrl,
            Exits = router.Exits, Policies = router.Policies, NodeTags = router.NodeTags,
            Rules = router.Rules, RuleSetSources = router.RuleSetSources,
            NodeDefaultRoutes = router.NodeDefaultRoutes, DefaultRoute = router.DefaultRoute
        };
        var resolver = new RouterPolicyResolver(settings, nodes.Select(node => node.NodeId));
        var hosts = nodes.Where(node => !node.SiteOnly).Select(node => node.NodeId).ToArray();
        var localExitTags = new Dictionary<Guid, string>();
        var meshTags = new HashSet<string>(StringComparer.Ordinal);
        var ownerUsers = new HashSet<string>(StringComparer.Ordinal);
        var policyTags = new Dictionary<string, string>(StringComparer.Ordinal);
        var policyByConfiguration = new Dictionary<string, string>(StringComparer.Ordinal);

        void AddRelayAuth(string username, string outbound) {
            if (ownerUsers.Add(username)) {
                relay.Users.Add(new SocksUserConfig { Username = username, Password = relayPassword });
                rules.Add(new SingBoxRouteRule {
                    Inbound = [RelayInboundTag], AuthUser = [username], Action = "route", Outbound = outbound
                });
            }
        }

        string AddNodeRelay(Guid nodeId) {
            var tag = $"{RuntimeNodeTagPrefix}{nodeId:D}";
            if (nodeId == localNodeId) return LocalTag;
            if (!nodeById.TryGetValue(nodeId, out var node) || node.SiteOnly) return BlockTag;
            if (string.IsNullOrWhiteSpace(localInterface))
                throw new InvalidOperationException($"No mesh interface has address {localNode.AwgMeshIp}");
            if (outbounds.All(item => item.Tag != tag)) {
                outbounds.Add(new SocksOutboundConfig {
                    Tag = tag, Server = node.AwgMeshIp, ServerPort = router.RelayPort,
                    Username = tag, Password = relayPassword, BindInterface = localInterface, Network = ["tcp", "udp"]
                });
                displays[tag] = new RouterOutboundDisplay(node.Name ?? nodeId.ToString("D"), node.Name);
            }

            return tag;
        }

        bool IsHosted(RouterExit exit, Guid nodeId) {
            return RouterPolicyResolver.IsHostedOn(exit, nodeId);
        }

        string AddLocalWarp(RouterExit exit, LocalWarpExitTarget warp) {
            var tag = $"{RuntimeExitTagPrefix}{exit.Id:N}";
            if (localExitTags.TryGetValue(exit.Id, out var existing)) return existing;
            var slotTags = new List<string>();
            var slots = localWarpState?.ActivePool ?? [];
            for (var index = 0; index < slots.Count; index++) {
                var slot = slots[index];
                if (!warpAccounts.TryGetValue(slot.AccountId, out var account)) continue;
                var slotTag = $"{tag}-s{index}";
                if (slot.Protocol is WarpScanProtocol.WireGuard or WarpScanProtocol.AmneziaWg) {
                    if (!account.HasWireGuard) continue;
                    var awg = slot.Protocol == WarpScanProtocol.AmneziaWg ? slot.AmneziaWg : null;
                    endpoints.Add(new WireGuardEndpointConfig {
                        Tag = slotTag, System = false,
                        Address = WarpAddresses(account.WireGuardIpv4, account.WireGuardIpv6),
                        PrivateKey = account.WireGuardPrivateKey!,
                        Peers = [
                            new WireGuardPeer {
                                Address = slot.EndpointAddress, Port = slot.EndpointPort,
                                PublicKey = account.WireGuardPeerPublicKey!, AllowedIps = ["0.0.0.0/0", "::/0"],
                                PersistentKeepaliveInterval = 25,
                                Reserved = account.WireGuardReserved?.Select(value => (int)value).ToArray()
                            }
                        ],
                        BindInterface = localNode.Warp?.BindInterface,
                        Jc = awg?.Jc, Jmin = awg?.Jmin, Jmax = awg?.Jmax, S1 = awg?.S1, S2 = awg?.S2, S3 = awg?.S3,
                        S4 = awg?.S4,
                        H1 = awg?.H1, H2 = awg?.H2, H3 = awg?.H3, H4 = awg?.H4, I1 = awg?.I1, I2 = awg?.I2,
                        I3 = awg?.I3, I4 = awg?.I4, I5 = awg?.I5,
                        HeaderProtectionKey = awg?.HeaderProtectionKey, RandomTrailers = awg?.RandomTrailers,
                        DisableCookies = awg?.DisableCookies
                    });
                    slotTags.Add(slotTag);
                }
                else if (slot.Protocol is WarpScanProtocol.Masque or WarpScanProtocol.MasqueH2) {
                    if (!account.HasMasque || string.IsNullOrWhiteSpace(slot.ServerName)) continue;
                    outbounds.Add(new MasqueOutboundConfig {
                        Tag = slotTag, Server = slot.EndpointAddress, ServerPort = slot.EndpointPort,
                        Profile = "cloudflare", VHttp = slot.Protocol == WarpScanProtocol.Masque ? "h3" : "h2",
                        PrivateKey = account.MasquePrivateKey!,
                        PublicKey = account.MasquePeerPublicKey!, Ip = account.MasqueIpv4, Ipv6 = account.MasqueIpv6,
                        Tls = new ClientTlsConfig { Enabled = true, ServerName = slot.ServerName },
                        BindInterface = localNode.Warp?.BindInterface
                    });
                    slotTags.Add(slotTag);
                }
            }

            if (slotTags.Count == 0) return BlockTag;
            if (slotTags.Count == 1) {
                // A single endpoint/outbound can keep the stable exit tag without a synthetic selector.
                var only = slotTags[0];
                var item = endpoints.FirstOrDefault(endpoint => endpoint.Tag == only) as object ??
                           outbounds.FirstOrDefault(item => item.Tag == only);
                if (item is EndpointConfig endpoint) endpoint.Tag = tag;
                else if (item is OutboundConfig outbound) outbound.Tag = tag;
                slotTags[0] = tag;
                return tag;
            }

            var pool = Math.Min(localNode.Warp?.PoolSize ?? warp.PoolSize, slotTags.Count);
            var urlTest = new UrlTestOutboundConfig
                { Tag = tag, Outbounds = slotTags, Url = router.DefaultProbeUrl, Interval = "30s" };
            switch (warp.BalanceMode) {
                case WarpLoadBalanceMode.Sticky:
                    urlTest.Mode = "round_robin";
                    urlTest.Balancer = new UrlTestBalancerConfig
                        { Pool = pool, PoolTolerance = 0, StickyHash = ["source_ip", "domain"] };
                    break;
                case WarpLoadBalanceMode.RoundRobin:
                    urlTest.Mode = "round_robin";
                    urlTest.Balancer = new UrlTestBalancerConfig
                        { Pool = pool, PoolTolerance = 0, StickyHash = ["none"] };
                    break;
                case WarpLoadBalanceMode.Failover: urlTest.Mode = "failover"; break;
                case WarpLoadBalanceMode.LowestLatency:
                    urlTest.Mode = "least_test";
                    urlTest.Tolerance = 50;
                    break;
                default: throw new InvalidOperationException($"Unsupported WARP balance mode {warp.BalanceMode}");
            }

            outbounds.Add(urlTest);
            return tag;
        }

        string AddLocalExit(RouterExit exit) {
            if (localExitTags.TryGetValue(exit.Id, out var existing)) return existing;
            var tag = $"{RuntimeExitTagPrefix}{exit.Id:N}";
            switch (exit.Target) {
                case LocalDirectExitTarget direct:
                    outbounds.Add(new DirectOutboundConfig {
                        Tag = tag, Inet4BindAddress = direct.Inet4BindAddress,
                        Inet6BindAddress = direct.Inet6BindAddress, RoutingMark = direct.RoutingMark
                    }); break;
                case LocalWarpExitTarget warp: tag = AddLocalWarp(exit, warp); break;
                case ExternalProxyExitTarget external when !string.IsNullOrWhiteSpace(external.OutboundJson):
                    outbounds.Add(new RawExternalOutboundConfig { Tag = tag, RawJson = external.OutboundJson }); break;
                default: return BlockTag;
            }

            localExitTags[exit.Id] = tag;
            exitTags[exit.Id] = tag;
            displays[tag] = new RouterOutboundDisplay(exit.Name ?? exit.Id.ToString("D"), localNode.Name);
            AddRelayAuth(tag, tag);
            return tag;
        }

        string AddMeshExit(RouterExit exit, Guid host) {
            var baseTag = $"{RuntimeExitTagPrefix}{exit.Id:N}";
            var hostTag = $"{baseTag}-via-{host:N}";
            if (!nodeById.TryGetValue(host, out var node) || node.SiteOnly) return BlockTag;
            if (string.IsNullOrWhiteSpace(localInterface))
                throw new InvalidOperationException($"No mesh interface has address {localNode.AwgMeshIp}");
            if (meshTags.Add(hostTag)) {
                outbounds.Add(new SocksOutboundConfig {
                    Tag = hostTag, Server = node.AwgMeshIp, ServerPort = router.RelayPort,
                    Username = baseTag, Password = relayPassword, BindInterface = localInterface,
                    Network = ["tcp", "udp"]
                });
                displays[hostTag] = new RouterOutboundDisplay(exit.Name ?? exit.Id.ToString("D"), node.Name);
            }

            exitTags[exit.Id] = hostTag;
            return hostTag;
        }

        string AddCandidate(RouterPolicyCandidate candidate) {
            if (candidate.Atomic.Exit is null) return candidate.ViaNodeId is { } host ? AddNodeRelay(host) : LocalTag;
            var exit = candidate.Atomic.Exit;
            if (candidate.ViaNodeId is null) return AddLocalExit(exit);
            return AddMeshExit(exit, candidate.ViaNodeId.Value);
        }

        string EnsurePolicy(RouterPolicy policy, Guid? policyId, Guid? ruleId) {
            var signature = StableHash(policy);
            var requestedTag = policyId is { } id ? $"router-policy-{id:N}" : $"router-policy-selector-{signature}";
            if (policyTags.TryGetValue(requestedTag, out var known)) {
                targets.Add(new RouterFailoverTarget(ruleId, policyId, known, false));
                return known;
            }

            if (policyByConfiguration.TryGetValue(signature, out var sharedTag)) {
                policyTags[requestedTag] = sharedTag;
                targets.Add(new RouterFailoverTarget(ruleId, policyId, sharedTag, false));
                return sharedTag;
            }

            var key = requestedTag;
            var tiers = new List<FailoverTierConfig>();
            foreach (var tier in policy.Tiers) {
                var resolved = resolver.ResolveTier(tier);
                foreach (var candidates in RouterPolicyResolver.ExpandTier(tier, resolved.Included, localNodeId, hosts,
                             exit => exit.Target is not LocalWarpExitTarget || localWarpState?.ActivePool.Count > 0)) {
                    var tags = candidates.Select(AddCandidate).Where(tag => tag != BlockTag)
                        .Distinct(StringComparer.Ordinal).ToList();
                    if (tags.Count == 0) continue;
                    tiers.Add(new FailoverTierConfig
                        { Mode = tier.Mode == RouterPolicyTierMode.Order ? "order" : "urltest", Outbounds = tags });
                }
            }

            var fallback = policy.Fallback == RouterPolicyFallback.Local ? LocalTag : BlockTag;
            if (tiers.Count == 0) {
                policyTags[key] = fallback;
                policyByConfiguration[signature] = fallback;
                targets.Add(new RouterFailoverTarget(ruleId, policyId, fallback, false));
                return fallback;
            }

            var failover = new FailoverOutboundConfig {
                Tag = key, Tiers = tiers, Fallback = fallback,
                Url = policy.ProbeUrlOverride ?? router.DefaultProbeUrl,
                Interval = $"{Math.Max(1, policy.ProbeIntervalSeconds)}s",
                Timeout = $"{Math.Max(1, policy.ProbeTimeoutMs)}ms", Tolerance = policy.SwitchToleranceMs,
                FailThreshold = policy.FailThreshold, RecoverThreshold = policy.RecoverThreshold,
                ReactiveFailover = policy.ReactiveFailover
            };
            failovers.Add(failover);
            outbounds.Add(failover);
            policyTags[key] = key;
            policyByConfiguration[signature] = key;
            targets.Add(new RouterFailoverTarget(ruleId, policyId, key, false));
            return key;
        }

        string BuildRouteTarget(RouterRoute route, Guid? ruleId = null) {
            if (route.Kind == RouterRouteKind.Local) return LocalTag;
            if (route.Kind == RouterRouteKind.Block) return BlockTag;
            var policy = resolver.ResolveRoute(route);
            return policy is null
                ? LocalTag
                : EnsurePolicy(policy, route.Kind == RouterRouteKind.Policy ? route.TargetId : null, ruleId);
        }

        // Materialize every owner, even when this node does not use the exit in a route.
        foreach (var exit in router.Exits.Where(exit => IsHosted(exit, localNodeId))) AddLocalExit(exit);
        // A peer connects using the receiver's node ID; the receiver maps that credential to local routing.
        AddRelayAuth($"{RuntimeNodeTagPrefix}{localNodeId:D}", LocalTag);
        foreach (var policy in router.Policies) EnsurePolicy(policy, policy.Id, null);
        var availableSets = ruleSets.ToDictionary(set => set.Tag, StringComparer.OrdinalIgnoreCase);
        var usedSets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (rule, parsed) in applicableRules) {
            List<string>? setTags = null;
            foreach (var reference in parsed.RuleSetReferences) {
                if (availableSets.TryGetValue(reference.Tag, out var set)) {
                    (setTags ??= []).Add(RouterRuleSetRuntimeTag.FromCanonical(set.Tag));
                    usedSets.Add(set.Tag);
                }
            }

            if (setTags is null && parsed.RuleSetReferences.Count > 0 && parsed.Domains.Count == 0 &&
                parsed.DomainSuffixes.Count == 0 && parsed.DomainKeywords.Count == 0 &&
                parsed.DomainRegexes.Count == 0 && parsed.DestinationCidrs.Count == 0) continue;
            var target = BuildRouteTarget(rule.Route, rule.Id);
            rules.Add(RouterRuleMatchCompiler.Compile(rule, parsed, setTags, target));
        }

        var effectiveDefault = router.NodeDefaultRoutes.FirstOrDefault(item => item.NodeId == localNodeId)?.Route ??
                               router.DefaultRoute;
        var defaultTag = BuildRouteTarget(effectiveDefault);
        targets.Add(new RouterFailoverTarget(null,
            effectiveDefault.Kind == RouterRouteKind.Policy ? effectiveDefault.TargetId : null, defaultTag, false));
        // Relay auth must be evaluated before sniff. Only explicit auth-user rules can relay;
        // all remaining relay inbound traffic is denied.
        var relayRules = rules.Where(rule => rule.Inbound?.Contains(RelayInboundTag) == true).ToList();
        rules = rules.Where(rule => rule.Inbound?.Contains(RelayInboundTag) != true).ToList();
        rules.InsertRange(0, relayRules);
        rules.Insert(relayRules.Count,
            new SingBoxRouteRule { Inbound = [RelayInboundTag], Action = "route", Outbound = BlockTag });
        rules.Insert(relayRules.Count + 1, new SingBoxRouteRule { Action = "sniff" });
        rules.Add(new SingBoxRouteRule { Action = "route", Outbound = defaultTag });
        outbounds.Sort((left, right) => StringComparer.Ordinal.Compare(left.Tag, right.Tag));
        return new RouterCompilation(outbounds, endpoints, rules, [relay], failovers, exitTags,
            ruleSets.Where(set => usedSets.Contains(set.Tag))
                .Select(set => set with { Tag = RouterRuleSetRuntimeTag.FromCanonical(set.Tag) }).ToArray(),
            defaultTag, targets, displays);

        static string StableHash(RouterPolicy policy) {
            var text = string.Join(";",
                           policy.Tiers.Select(tier =>
                               $"{tier.Mode}:{tier.MeshStrategy}:{string.Join(',', tier.Include)}:{string.Join(',', tier.Exclude)}")) +
                       $"|{policy.Fallback}|{policy.ProbeUrlOverride}|{policy.ProbeIntervalSeconds}|{policy.ProbeTimeoutMs}|{policy.SwitchToleranceMs}|{policy.FailThreshold}|{policy.RecoverThreshold}|{policy.ReactiveFailover}";
            return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16].ToLowerInvariant();
        }

        static List<string> WarpAddresses(string? ipv4, string? ipv6) {
            var result = new List<string>(2);
            if (!string.IsNullOrWhiteSpace(ipv4)) result.Add(ipv4.Contains('/') ? ipv4 : ipv4 + "/32");
            if (!string.IsNullOrWhiteSpace(ipv6)) result.Add(ipv6.Contains('/') ? ipv6 : ipv6 + "/128");
            return result;
        }
    }

    internal static IReadOnlyList<(RouterRule Rule, RouterRuleTargetParseResult Targets)> ParseApplicableRules(
        RouterConfiguration router, Guid localNodeId) {
        if (!router.Enabled) return [];
        var result = new List<(RouterRule, RouterRuleTargetParseResult)>();
        foreach (var rule in router.Rules) {
            if (!rule.Enabled || !IsRuleApplicable(rule, localNodeId)) continue;
            var targets = RouterRuleTargetParser.Parse(rule.TargetsText);
            if (targets.Errors.Count != 0)
                throw new InvalidOperationException(
                    $"Router rule '{rule.Name}', line {targets.Errors[0].LineNumber}: {targets.Errors[0].Message}");
            result.Add((rule, targets));
        }

        return result;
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