namespace ShadowVPN2.Contracts.Routing;

public static class RouterRuleMatchCompiler {
    public static SingBoxRouteRule Compile(RouterRule rule, RouterRuleTargetParseResult targets,
        List<string>? setTags, string outbound) {
        var filters = new SingBoxRouteRule {
            Protocol = rule.Protocols.Count == 0 ? null : rule.Protocols,
            PortRange = rule.DestinationPorts.Count == 0
                ? null
                : rule.DestinationPorts.Select(range => $"{range.From}:{range.To}").ToList(),
            Network = rule.Networks.Count == 0
                ? null
                : rule.Networks.Select(network => network.ToString().ToLowerInvariant()).ToList(),
            Action = null
        };
        var literals = new SingBoxRouteRule {
            Domain = NonEmpty(targets.Domains), DomainSuffix = NonEmpty(targets.DomainSuffixes),
            DomainKeyword = NonEmpty(targets.DomainKeywords), DomainRegex = NonEmpty(targets.DomainRegexes),
            IpCidr = NonEmpty(targets.DestinationCidrs), Action = null
        };
        var match = targets.HasTargets ? literals : filters;
        if (setTags is { Count: > 0 }) {
            match = new SingBoxRouteRule { RuleSet = setTags, Action = null };
            if (literals.Domain is not null || literals.DomainSuffix is not null ||
                literals.DomainKeyword is not null ||
                literals.DomainRegex is not null || literals.IpCidr is not null)
                match = Logical("or", literals, match);
        }

        if (match != filters && (filters.Protocol != null || filters.PortRange != null || filters.Network != null)) {
            if (match == literals) {
                // Literal destination matchers share sing-box's built-in OR group.
                match.Protocol = filters.Protocol;
                match.PortRange = filters.PortRange;
                match.Network = filters.Network;
            }
            else match = Logical("and", match, filters);
        }

        match.Invert = rule.Invert;
        match.Action = "route";
        match.Outbound = outbound;
        return match;
    }

    private static IReadOnlyList<string>? NonEmpty(IReadOnlyList<string> values) {
        return values.Count == 0 ? null : values;
    }

    private static SingBoxRouteRule Logical(string mode, SingBoxRouteRule left, SingBoxRouteRule right) {
        return new SingBoxRouteRule { Type = "logical", Mode = mode, Rules = [left, right], Action = null };
    }
}