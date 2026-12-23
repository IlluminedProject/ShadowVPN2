using ShadowVPN2.Contracts.Routing;

namespace ShadowVPN2.Frontend.Components.Router;

internal sealed class RouterRuleSetDiagnostics(
    IReadOnlyList<RouterRuleSetSource> sources,
    RouterRuleSetIndexResponse? index) {
    public IReadOnlyList<RouterRuleSetResolvedTag> Entries { get; } =
        RouterRuleSetTagResolver.Resolve(sources, index ?? new RouterRuleSetIndexResponse());

    public IEnumerable<Issue> GetIssues(RouterRuleTargetParseResult targets) {
        foreach (var error in targets.Errors)
            yield return new Issue(error.LineNumber, error.Message, false);

        foreach (var reference in targets.RuleSetReferences) {
            var resolved = RouterRuleSetTagResolver.TryResolve(Entries, reference.Tag, out var canonical,
                out var winner, out var error);
            var status = winner is null ? null : GetStatus(winner.Source);
            if (resolved && HasArtifact(winner!, canonical!, status)) continue;

            var baseTag = reference.Tag.Split('@', 2)[0];
            var pending = resolved
                ? IsPending(winner!.Source)
                : winner is null &&
                  sources.Any(source => CouldSupply(source, baseTag) && IsPending(source));
            var message = pending
                ? $"Rule set '{reference.Tag}' is awaiting source synchronization."
                : error ?? $"Rule set '{reference.Tag}' has no compiled artifact.";
            var failure = status?.Error ?? (winner is null
                ? sources.Where(source => CouldSupply(source, baseTag))
                    .Select(GetStatus)
                    .FirstOrDefault(candidate => candidate?.State == RouterRuleSetSourceSyncState.Failed)?.Error
                : null);
            if (failure is not null && !pending) message += $" {failure}";
            yield return new Issue(reference.LineNumber, message, pending, true);
        }
    }

    public List<string> GetAvailableRuntimeTags(RouterRuleTargetParseResult targets) {
        var tags = new List<string>();
        foreach (var reference in targets.RuleSetReferences) {
            if (RouterRuleSetTagResolver.TryResolve(Entries, reference.Tag, out var canonical, out var winner, out _) &&
                HasArtifact(winner, canonical, GetStatus(winner.Source)))
                tags.Add(RouterRuleSetRuntimeTag.FromCanonical(canonical));
        }

        return tags;
    }

    private bool HasArtifact(RouterRuleSetResolvedTag winner, string canonical, RouterRuleSetSourceStatus? status) {
        return index is not null && status?.Fingerprint is { } fingerprint &&
               fingerprint == RouterRuleSetSourceFingerprint.Compute(winner.Source) &&
               index.Artifacts.Any(artifact => artifact.SourceId == winner.Source.Id &&
                                               artifact.Tag.Equals(canonical, StringComparison.OrdinalIgnoreCase));
    }

    public bool SkipsRule(RouterRuleTargetParseResult targets, IReadOnlyList<Issue> issues) {
        return targets.RuleSetReferences.Count > 0 &&
               targets.RuleSetReferences.Count == issues.Count(issue => issue.Unavailable) &&
               targets.Domains.Count + targets.DomainSuffixes.Count + targets.DomainKeywords.Count +
               targets.DomainRegexes.Count + targets.DestinationCidrs.Count == 0;
    }

    private RouterRuleSetSourceStatus? GetStatus(RouterRuleSetSource source) {
        return index?.Sources.FirstOrDefault(status => status.SourceId == source.Id);
    }

    private bool IsPending(RouterRuleSetSource source) {
        var status = GetStatus(source);
        return status is null || status.State is RouterRuleSetSourceSyncState.Idle or
                   RouterRuleSetSourceSyncState.Pending or RouterRuleSetSourceSyncState.Syncing ||
               (status.SyncFingerprint ?? status.Fingerprint) != RouterRuleSetSourceFingerprint.Compute(source);
    }

    private static bool CouldSupply(RouterRuleSetSource source, string tag) {
        if (!source.Enabled || source.Kind != RouterRuleSetSourceKind.Url) return false;
        if (!RouterRuleSetSourceFormats.IsCollection(source))
            return string.Equals(source.TagName, tag, StringComparison.OrdinalIgnoreCase);
        return string.IsNullOrWhiteSpace(source.TagPrefix) ||
               tag.StartsWith(source.TagPrefix + ":", StringComparison.OrdinalIgnoreCase);
    }

    internal sealed record Issue(int LineNumber, string Message, bool Pending, bool Unavailable = false) {
        public override string ToString() {
            return $"Line {LineNumber}: {Message}";
        }
    }
}