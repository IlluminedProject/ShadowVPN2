using System.Text.Json;
using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Data.SingBox;

internal static class RouterRuleSetSourceJson {
    internal static Task WriteAsync(string path, RouterRuleTargetParseResult targets,
        CancellationToken cancellationToken) {
        var matches = new Dictionary<string, object>();
        Add("domain", targets.Domains);
        Add("domain_suffix", targets.DomainSuffixes);
        Add("domain_keyword", targets.DomainKeywords);
        Add("domain_regex", targets.DomainRegexes);
        Add("ip_cidr", targets.DestinationCidrs);
        return WriteAsync(path, matches, false, cancellationToken);

        void Add(string key, IReadOnlyList<string> values) {
            if (values.Count != 0) matches.Add(key, values);
        }
    }

    internal static Task WriteAsync(string path, IEnumerable<RouterV2RayRuleSetEntry> entries, bool invert,
        CancellationToken cancellationToken) {
        var matches = new Dictionary<string, object>();
        foreach (var entry in entries) {
            var key = entry.Kind switch {
                RouterV2RayMatchKind.Domain => "domain",
                RouterV2RayMatchKind.DomainSuffix => "domain_suffix",
                RouterV2RayMatchKind.DomainKeyword => "domain_keyword",
                RouterV2RayMatchKind.DomainRegex => "domain_regex",
                RouterV2RayMatchKind.IpCidr => "ip_cidr",
                _ => throw new InvalidDataException("Unknown V2Ray matcher")
            };
            if (!matches.TryGetValue(key, out var values)) matches.Add(key, values = new List<string>());
            ((List<string>)values).Add(entry.Value);
        }

        return WriteAsync(path, matches, invert, cancellationToken);
    }

    private static async Task WriteAsync(string path, Dictionary<string, object> matches, bool invert,
        CancellationToken cancellationToken) {
        // A character followed by the start-of-text assertion cannot match.
        if (matches.Count == 0) matches.Add("domain_regex", new[] { @"a\A" });
        if (invert) matches.Add("invert", true);
        await using var stream =
            new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, true);
        await JsonSerializer.SerializeAsync(stream, new { version = 3, rules = new[] { matches } },
            cancellationToken: cancellationToken);
    }
}