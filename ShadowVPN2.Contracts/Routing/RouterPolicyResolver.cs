namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterPolicyResolver {
    private readonly Dictionary<Guid, IReadOnlyList<RouterPolicyResolvedAtomic>> effectivePolicies = [];
    private readonly Dictionary<Guid, RouterPolicy> policies;
    private readonly HashSet<Guid> visiting = [];

    public RouterPolicyResolver(RouterSettingsDto settings, IEnumerable<Guid> nodeIds,
        Func<RouterPolicyResolvedAtomic, IEnumerable<string>>? systemTags = null) {
        policies = settings.Policies.ToDictionary(policy => policy.Id);
        var labels = settings.NodeTags.ToDictionary(item => item.NodeId, item => item.Tags);
        Atomics = nodeIds.Distinct().Select(id => CreateAtomic(id, null, labels.GetValueOrDefault(id) ?? []))
            .Concat(settings.Exits.Select(exit => CreateAtomic(exit.Id, exit, exit.Tags))).ToArray();

        RouterPolicyResolvedAtomic CreateAtomic(Guid id, RouterExit? exit, IEnumerable<string> manualTags) {
            var tags = new List<string> {
                exit is null ? $"node:{id:D}" : $"exit:{id:D}",
                exit?.Target switch {
                    ExternalProxyExitTarget => "type:proxy",
                    LocalWarpExitTarget => "type:warp",
                    LocalDirectExitTarget => "type:direct",
                    _ => "type:node"
                }
            };
            if (exit?.Target is ExternalProxyExitTarget proxy && IsValidManualTag(ProtocolTag(proxy.Protocol)))
                tags.Add($"proto:{ProtocolTag(proxy.Protocol)}");
            tags.AddRange(manualTags.Select(NormalizeManualTag).Where(IsValidManualTag).Select(tag => $"#{tag}"));
            var atomic = new RouterPolicyResolvedAtomic(id, exit, tags);
            if (systemTags is not null) tags.AddRange(systemTags(atomic));
            return atomic;
        }
    }

    public IReadOnlyList<RouterPolicyResolvedAtomic> Atomics { get; }

    public RouterPolicy? ResolveRoute(RouterRoute route) {
        return route.Kind switch {
            RouterRouteKind.Policy when route.TargetId is { } id => policies.GetValueOrDefault(id),
            RouterRouteKind.Selector when IsValidSelector(route.TargetSelector) => new RouterPolicy {
                Tiers = [new RouterPolicyTier { Include = [route.TargetSelector!] }]
            },
            _ => null
        };
    }

    public RouterPolicyTierResolution ResolveTier(RouterPolicyTier tier) {
        var exclusions = ResolveExpressions(tier.Exclude).ToHashSet();
        var included = new List<RouterPolicyResolvedAtomic>();
        var excluded = new List<RouterPolicyResolvedAtomic>();
        foreach (var atomic in ResolveExpressions(tier.Include))
            (exclusions.Contains(atomic) ? excluded : included).Add(atomic);
        return new RouterPolicyTierResolution(included, excluded);
    }

    private IEnumerable<RouterPolicyResolvedAtomic> ResolveExpressions(IEnumerable<string> expressions) {
        var seen = new HashSet<RouterPolicyResolvedAtomic>();
        foreach (var expression in expressions) {
            if (!IsValidExpression(expression)) continue;
            foreach (var alternative in expression.Split('|', StringSplitOptions.TrimEntries)) {
                var terms = alternative.Split('+', StringSplitOptions.TrimEntries);
                var matches = ResolveTerm(terms[0]);
                for (var index = 1; index < terms.Length; index++) {
                    var intersection = ResolveTerm(terms[index]).ToHashSet();
                    matches = matches.Where(intersection.Contains);
                }

                foreach (var atomic in matches) {
                    if (seen.Add(atomic))
                        yield return atomic;
                }
            }
        }
    }

    private IEnumerable<RouterPolicyResolvedAtomic> ResolveTerm(string term) {
        return term.Split('|', StringSplitOptions.TrimEntries)
            .SelectMany(alternative => {
                var terms = alternative.Split('+', StringSplitOptions.TrimEntries);
                var matches = ResolveTermAtomics(terms[0]);
                foreach (var next in terms.Skip(1)) {
                    var intersection = ResolveTermAtomics(next).ToHashSet();
                    matches = matches.Where(intersection.Contains);
                }

                return matches;
            }).Distinct();
    }

    private IEnumerable<RouterPolicyResolvedAtomic> ResolveTermAtomics(string term) {
        if (TryPolicyReference(term, out var id)) return ResolvePolicy(id);
        var canonical = NormalizeTerm(term);
        return Atomics.Where(atomic => atomic.Tags.Contains(canonical, StringComparer.OrdinalIgnoreCase));
    }

    private IReadOnlyList<RouterPolicyResolvedAtomic> ResolvePolicy(Guid id) {
        // A half-edited policy can have a cycle in the preview; never recurse into the active path.
        if (effectivePolicies.TryGetValue(id, out var cached)) return cached;
        if (!policies.TryGetValue(id, out var policy) || !visiting.Add(id)) return [];
        var result = policy.Tiers.SelectMany(tier => ResolveTier(tier).Included).Distinct().ToArray();
        visiting.Remove(id);
        effectivePolicies[id] = result;
        return result;
    }

    public static IReadOnlyList<IReadOnlyList<RouterPolicyCandidate>> ExpandTier(RouterPolicyTier tier,
        IEnumerable<RouterPolicyResolvedAtomic> atomics, Guid localNodeId, IEnumerable<Guid> hostNodeIds,
        Func<RouterExit, bool>? localAvailable = null) {
        var hosts = hostNodeIds as IReadOnlyList<Guid> ?? hostNodeIds.ToArray();
        var candidates = new List<RouterPolicyCandidate>();
        foreach (var atomic in atomics) {
            if (atomic.Exit is not { } exit) {
                if (atomic.Id == localNodeId || hosts.Contains(atomic.Id))
                    candidates.Add(new RouterPolicyCandidate(atomic, atomic.Id == localNodeId ? null : atomic.Id));
                continue;
            }

            if (IsHostedOn(exit, localNodeId) && (localAvailable?.Invoke(exit) ?? true))
                candidates.Add(new RouterPolicyCandidate(atomic, null));
            if (exit.AllowMeshFallback) {
                foreach (var host in hosts) {
                    if (host != localNodeId && IsHostedOn(exit, host))
                        candidates.Add(new RouterPolicyCandidate(atomic, host));
                }
            }
        }

        if (candidates.Count == 0) return [];
        if (tier.MeshStrategy == RouterPolicyMeshStrategy.PureFastest) return [candidates];
        var local = candidates.Where(candidate => candidate.ViaNodeId is null).ToArray();
        var mesh = candidates.Where(candidate => candidate.ViaNodeId is not null).ToArray();
        return local.Length == 0 ? [mesh] : mesh.Length == 0 ? [local] : [local, mesh];
    }

    public static bool IsHostedOn(RouterExit exit, Guid nodeId) {
        return MatchesScope(exit.Target.NodeScope, exit.Target.NodeIds, nodeId);
    }

    public static bool MatchesScope(RouterRuleNodeScope scope, IEnumerable<Guid> nodeIds, Guid nodeId) {
        return scope switch {
            RouterRuleNodeScope.All => true,
            RouterRuleNodeScope.Include => nodeIds.Contains(nodeId),
            RouterRuleNodeScope.Exclude => !nodeIds.Contains(nodeId),
            _ => false
        };
    }

    public static bool IsValidExpression(string? expression) {
        return !string.IsNullOrWhiteSpace(expression) &&
               expression.Split('|', StringSplitOptions.TrimEntries)
                   .All(alternative => alternative.Length > 0 &&
                                       alternative.Split('+',
                                               StringSplitOptions.TrimEntries)
                                           .All(term => IsValidTerm(term, true)));
    }

    public static bool IsValidSelector(string? expression) {
        return expression is not null && IsValidTerm(expression.Trim(), false);
    }

    private static bool IsValidTerm(string term, bool allowPolicy) {
        if (term.StartsWith('@')) return allowPolicy && TryPolicyReference(term, out _);
        if (term.StartsWith('#')) return IsValidManualTag(term[1..].ToLowerInvariant());
        var colon = term.IndexOf(':');
        if (colon < 1) return false;
        var value = term[(colon + 1)..];
        return term[..colon].ToLowerInvariant() switch {
            "node" or "exit" => TryId(value, out _),
            "type" => value.ToLowerInvariant() is "node" or "proxy" or "warp" or "direct",
            _ => IsValidManualTag(term[..colon].ToLowerInvariant()) && IsValidManualTag(value.ToLowerInvariant())
        };
    }

    public static bool TryPolicyReference(string term, out Guid id) {
        return TryId(term.StartsWith('@') ? term[1..] : null, out id);
    }

    private static bool TryId(string? value, out Guid id) {
        return (Guid.TryParseExact(value, "D", out id) || Guid.TryParseExact(value, "N", out id)) && id != Guid.Empty;
    }

    public static string NormalizeExpression(string expression) {
        return string.Join(" | ",
            expression.Split('|', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                .Select(alternative => string.Join(" + ",
                    alternative.Split('+', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                        .Select(term => NormalizeTerm(term).ToLowerInvariant()))));
    }

    private static string NormalizeTerm(string term) {
        var colon = term.IndexOf(':');
        if (colon >= 0 && TryId(term[(colon + 1)..], out var id)) return $"{term[..colon].ToLowerInvariant()}:{id:D}";
        return term.Trim().ToLowerInvariant();
    }

    public static bool IsValidManualTag(string? tag) {
        return tag is { Length: > 0 } &&
               tag.All(character =>
                   character is >= 'a' and <= 'z' or >= '0' and <= '9' or '_'
                       or '-');
    }

    public static string NormalizeManualTag(string tag) {
        var trimmed = tag.Trim();
        return (trimmed.StartsWith('#') ? trimmed[1..] : trimmed).ToLowerInvariant();
    }

    private static string ProtocolTag(string protocol) {
        return protocol.Trim().ToLowerInvariant() switch {
            "hysteria2" => "hy2",
            "shadowsocks" => "ss",
            var other => other
        };
    }
}