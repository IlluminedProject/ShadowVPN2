using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Frontend.Components.Router;

public static class RouterTargetSuggestions {
    private static readonly (string Text, string Description)[] Prefixes = [
        ("domain:", "Domain and its subdomains"), ("suffix:", "Domain suffix"), ("full:", "Exact domain"),
        ("ip:", "IP address or network"), ("cidr:", "IP network"), ("keyword:", "Domain substring"),
        ("regexp:", "Domain regular expression"), ("ruleset:", "Rule-set tag")
    ];

    private static readonly (string Text, string Description)[] Examples = [
        ("example.com", "Domain suffix example"), ("192.0.2.1", "IP address example"),
        ("192.0.2.0/24", "CIDR example")
    ];

    public static IReadOnlyList<(string Text, string Description)> Find(string line,
        IReadOnlyList<RouterRuleSetResolvedTag> entries) {
        var comment = line.IndexOf('#');
        var query = (comment < 0 ? line : line[..comment]).Trim();
        if (query.Length == 0 && comment >= 0) return [];
        var explicitTag = query.StartsWith("ruleset:", StringComparison.OrdinalIgnoreCase);
        var tagQuery = explicitTag ? query[8..] : query;
        var candidates = new List<(string Text, string Tag, Guid SourceId, string SourceName, int Rank)>();
        var suggestions = new List<(string Text, string Description)>();
        foreach (var prefix in Prefixes) {
            if (prefix.Text.StartsWith(query, StringComparison.OrdinalIgnoreCase) &&
                !prefix.Text.Equals(query, StringComparison.OrdinalIgnoreCase)) suggestions.Add(prefix);
        }

        if (query.Length == 0) suggestions.AddRange(Examples);
        foreach (var entry in entries) {
            if (entry.ShadowedBySourceId is not null) continue;
            var tag = entry.Tag.Tag;
            var at = tagQuery.IndexOf('@');
            if (at >= 0) {
                if (!tag.Equals(tagQuery[..at], StringComparison.OrdinalIgnoreCase) ||
                    (!entry.Tag.SupportsAttributes && !entry.Tag.SupportsPrebuiltAttributes)) continue;
                foreach (var attribute in entry.Tag.Attributes) {
                    Add(tag + "@" + attribute);
                    if (entry.Tag.SupportsAttributes) Add(tag + "@!" + attribute);
                }
            }
            else Add(tag);

            void Add(string value) {
                var match = value.IndexOf(tagQuery, StringComparison.OrdinalIgnoreCase);
                if (match < 0) return;
                var colon = value.IndexOf(':');
                var insertion = explicitTag || colon < 0 || RouterRuleTargetParser.IsReservedPrefix(value[..colon])
                    ? "ruleset:" + value
                    : value;
                if (insertion.Equals(query, StringComparison.OrdinalIgnoreCase)) return;
                candidates.Add((insertion, tag, entry.Source.Id, entry.Source.GetDisplayName(), match == 0 ? 0 : 1));
            }
        }

        foreach (var item in candidates.OrderBy(item => item.Rank)
                     .ThenBy(item => item.Text, StringComparer.OrdinalIgnoreCase).Take(8)) {
            var shadowed = entries.Where(candidate => candidate.ShadowedBySourceId == item.SourceId &&
                                                      candidate.Tag.Tag.Equals(item.Tag,
                                                          StringComparison.OrdinalIgnoreCase))
                .Select(candidate => candidate.Source.GetDisplayName()).Distinct().ToArray();
            var description = shadowed.Length == 0
                ? item.SourceName
                : item.SourceName + " · overrides " + string.Join(", ", shadowed);
            suggestions.Add((item.Text, description));
        }

        return suggestions;
    }
}