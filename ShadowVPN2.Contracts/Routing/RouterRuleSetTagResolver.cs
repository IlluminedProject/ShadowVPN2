using System.Diagnostics.CodeAnalysis;

namespace ShadowVPN2.Contracts.Routing;

public static class RouterRuleSetTagResolver {
    public static IReadOnlyList<RouterRuleSetResolvedTag> Resolve(IReadOnlyList<RouterRuleSetSource> sources,
        RouterRuleSetIndexResponse index) {
        var statuses = index.Sources.ToDictionary(source => source.SourceId);
        var winners = new Dictionary<string, RouterRuleSetSource>(StringComparer.OrdinalIgnoreCase);
        var resolved = new List<RouterRuleSetResolvedTag>();
        foreach (var source in sources) {
            if (!source.Enabled) continue;
            var tags = GetCurrentTags(source, statuses);
            foreach (var tag in tags.DistinctBy(tag => tag.Tag, StringComparer.OrdinalIgnoreCase)) {
                if (winners.TryAdd(tag.Tag, source)) {
                    resolved.Add(new RouterRuleSetResolvedTag(source, tag));
                }
                else {
                    var winner = winners[tag.Tag];
                    resolved.Add(new RouterRuleSetResolvedTag(source, tag, winner.Id, winner.GetDisplayName()));
                }
            }
        }

        return resolved;
    }

    public static bool TryResolve(IReadOnlyList<RouterRuleSetResolvedTag> entries, string tag,
        [NotNullWhen(true)] out string? canonicalTag, [NotNullWhen(true)] out RouterRuleSetResolvedTag? winner,
        [NotNullWhen(false)] out string? error) {
        var attributeStart = tag.IndexOf('@');
        var baseTag = attributeStart < 0 ? tag : tag[..attributeStart];
        winner = entries.FirstOrDefault(entry => entry.ShadowedBySourceId == null &&
                                                 entry.Tag.Tag.Equals(baseTag, StringComparison.OrdinalIgnoreCase));
        return TryResolveTag(tag, baseTag, attributeStart, winner, out canonicalTag, out error);
    }

    public static IReadOnlyDictionary<string, RouterRuleSetResolvedTag> ResolveRequired(
        IReadOnlyList<RouterRuleSetResolvedTag> entries, IEnumerable<RouterRuleSetReference> references,
        bool skipUnavailable = false) {
        var winners = GetWinners(entries);
        var required = new Dictionary<string, RouterRuleSetResolvedTag>(StringComparer.OrdinalIgnoreCase);
        foreach (var reference in references) {
            var tag = reference.Tag;
            var attributeStart = tag.IndexOf('@');
            var baseTag = attributeStart < 0 ? tag : tag[..attributeStart];
            var winner = winners.GetValueOrDefault(baseTag);
            if (!TryResolveTag(tag, baseTag, attributeStart, winner, out var canonicalTag, out var error)) {
                if (skipUnavailable) continue;
                throw new InvalidOperationException($"Line {reference.LineNumber}: {error}");
            }

            required.TryAdd(canonicalTag, winner);
        }

        var sourceOrder = entries.Select(entry => entry.Source.Id).Distinct()
            .Select((id, order) => (id, order)).ToDictionary(item => item.id, item => item.order);
        return required.OrderBy(pair => sourceOrder[pair.Value.Source.Id])
            .ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.OrdinalIgnoreCase);
    }

    public static string? GetInlineTagName(RouterRuleSetSource source) {
        return source.Kind == RouterRuleSetSourceKind.Inline && source.TagName is { } tag &&
               RouterRuleTargetParser.IsValidTag(tag.AsSpan())
            ? tag
            : null;
    }

    private static IReadOnlyList<RouterRuleSetTag> GetCurrentTags(RouterRuleSetSource source,
        Dictionary<Guid, RouterRuleSetSourceStatus> statuses) {
        if (source.Kind == RouterRuleSetSourceKind.Inline)
            return GetInlineTagName(source) is { } tag ? [new RouterRuleSetTag { Tag = tag }] : [];
        return statuses.TryGetValue(source.Id, out var status) &&
               status.Fingerprint == RouterRuleSetSourceFingerprint.Compute(source)
            ? status.Tags
            : [];
    }

    private static Dictionary<string, RouterRuleSetResolvedTag> GetWinners(
        IEnumerable<RouterRuleSetResolvedTag> entries) {
        return entries.Where(entry => entry.ShadowedBySourceId == null)
            .ToDictionary(entry => entry.Tag.Tag, StringComparer.OrdinalIgnoreCase);
    }

    private static bool TryResolveTag(string tag, string baseTag, int attributeStart,
        [NotNullWhen(true)] RouterRuleSetResolvedTag? winner, [NotNullWhen(true)] out string? canonicalTag,
        [NotNullWhen(false)] out string? error) {
        canonicalTag = null;
        if (winner == null) {
            error = $"Rule set '{baseTag}' not found in enabled sources";
            return false;
        }

        if (attributeStart < 0) {
            canonicalTag = winner.Tag.Tag;
            error = null;
            return true;
        }

        if (!winner.Tag.SupportsAttributes && !winner.Tag.SupportsPrebuiltAttributes) {
            error = $"Rule set '{baseTag}' from '{winner.Source.GetDisplayName()}' does not support attributes";
            return false;
        }

        var attribute = tag[(attributeStart + 1)..];
        var inverted = attribute.StartsWith('!');
        if (inverted) {
            if (!winner.Tag.SupportsAttributes) {
                error =
                    $"Rule set '{baseTag}' from '{winner.Source.GetDisplayName()}' supports only prebuilt attributes and cannot invert them";
                return false;
            }

            attribute = attribute[1..];
        }

        var canonicalAttribute = winner.Tag.Attributes.FirstOrDefault(value =>
            value.Equals(attribute, StringComparison.OrdinalIgnoreCase));
        if (canonicalAttribute == null) {
            error = $"Rule set '{baseTag}' from '{winner.Source.GetDisplayName()}' has no attribute '{attribute}'";
            return false;
        }

        canonicalTag = winner.Tag.Tag + "@" + (inverted ? "!" : "") + canonicalAttribute;
        error = null;
        return true;
    }
}