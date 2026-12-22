using System.ComponentModel;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Raven.Client.Exceptions;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Exceptions;

namespace ShadowVPN2.Data.SingBox;

public sealed class RouterRuleSetSynchronizer(
    RouterRuleSetStore store,
    RouterRuleSetSourcePreparer preparer,
    ILogger<RouterRuleSetSynchronizer> logger) {
    private static readonly TimeSpan RefreshInterval = TimeSpan.FromHours(24);
    private readonly SemaphoreSlim syncLock = new(1, 1);

    internal async Task<JsonElement?> ReadTagAsync(RouterRuleSetSource source, string tag, CancellationToken token) {
        try {
            return await preparer.ReadTagAsync(source, tag, token);
        }
        catch (Exception exception) when (IsSourceError(exception)) {
            logger.LogWarning(exception, "Failed to preview rule-set source {SourceId}", source.Id);
            throw new AppException(502, "Could not load the rule-set tag contents.", exception);
        }
    }

    public async Task<RouterRuleSetIndexResponse> GetRuleSetIndexAsync(CancellationToken cancellationToken = default) {
        var index = await store.LoadAsync(cancellationToken);
        return ToResponse(index);
    }

    public Task<RouterRuleSetRefreshResponse> SynchronizeAsync(IReadOnlyList<RouterRuleSetSource> sources,
        string directory, IEnumerable<RouterRuleSetReference> requiredReferences, bool forceRefresh = false,
        CancellationToken cancellationToken = default) {
        return SynchronizeAsync(directory, _ => (sources, requiredReferences.ToArray(), true), forceRefresh, false,
            cancellationToken);
    }

    internal Task<RouterRuleSetRefreshResponse> SynchronizeConfigurationAsync(string directory, bool forceRefresh,
        bool staleOnly, CancellationToken cancellationToken,
        Action<EntityGlobalConfiguration>? updateConfiguration = null) {
        return SynchronizeAsync(directory, configuration => {
            updateConfiguration?.Invoke(configuration);
            var router = configuration.Router;
            if (staleOnly && !router.Enabled) return null;
            return (router.RuleSetSources, router.Enabled
                ? router.Rules.Where(rule => rule.Enabled)
                    .SelectMany(rule => RouterRuleTargetParser.Parse(rule.TargetsText).RuleSetReferences).ToArray()
                : [], router.Enabled || forceRefresh);
        }, forceRefresh, staleOnly, cancellationToken);
    }

    private async Task<RouterRuleSetRefreshResponse> SynchronizeAsync(string directory,
        Func<EntityGlobalConfiguration, (IReadOnlyList<RouterRuleSetSource> Sources, RouterRuleSetReference[] References
            , bool IndexSources)?> select,
        bool forceRefresh, bool staleOnly, CancellationToken cancellationToken) {
        await syncLock.WaitAsync(cancellationToken);
        try {
            for (var attempt = 0;; attempt++) {
                var snapshot = await store.LoadSnapshotAsync(cancellationToken);
                if (select(snapshot.Configuration) is not { } selection) return new RouterRuleSetRefreshResponse();
                try {
                    return await SynchronizeSnapshotAsync(snapshot, selection.Sources, selection.References, directory,
                        forceRefresh, staleOnly, selection.IndexSources, cancellationToken);
                }
                catch (ConcurrencyException) when (attempt < 2) { }
            }
        }
        finally {
            syncLock.Release();
        }
    }

    private async Task<RouterRuleSetRefreshResponse> SynchronizeSnapshotAsync(RouterRuleSetStore.Snapshot snapshot,
        IReadOnlyList<RouterRuleSetSource> sources, RouterRuleSetReference[] references, string directory,
        bool forceRefresh, bool staleOnly, bool indexSources, CancellationToken cancellationToken) {
        string? workingDirectory = null;
        try {
            var previous = snapshot.Index;
            var next = new EntityRouterRuleSetIndex();
            var statuses = new List<RouterRuleSetSourceStatus>(sources.Count);
            var refreshedSourceIds = new HashSet<Guid>();
            var changed = false;
            var artifacts = new List<RouterRuleSetArtifact>();
            var paths = new Dictionary<string, string>(StringComparer.Ordinal);
            var prepared = new Dictionary<Guid, RouterPreparedRuleSetSource>();
            var previousStatuses = ToResponse(previous).Sources.ToDictionary(status => status.SourceId);
            var previousArtifacts = previous.Artifacts.ToDictionary(artifact => artifact.Tag,
                StringComparer.OrdinalIgnoreCase);
            var now = DateTimeOffset.UtcNow;
            foreach (var source in sources.Where(source => source.Enabled)) {
                var fingerprint = RouterRuleSetSourceFingerprint.Compute(source);
                previousStatuses.TryGetValue(source.Id, out var old);
                if (old?.Fingerprint != fingerprint) old = null;
                changed |= old is not null &&
                           (old.SourceName != source.GetDisplayName() || previous.SourceFingerprints is not null);
                if (!forceRefresh && (!indexSources ||
                                      (old is { Error: null, LastSyncedAt: { } lastSync } &&
                                       now - lastSync < RefreshInterval))) {
                    if (old is not null) statuses.Add(CreateStatus(source, old.Tags, old.LastSyncedAt, old.Error));
                    continue;
                }

                try {
                    var result = await PrepareAsync(source);
                    statuses.Add(CreateStatus(source, result.Tags, now, null));
                    refreshedSourceIds.Add(source.Id);
                    changed = true;
                }
                catch (Exception exception) when (IsSourceError(exception)) {
                    logger.LogWarning(exception, "Failed to index router rule-set source {SourceName}",
                        source.GetDisplayName());
                    statuses.Add(CreateStatus(source, old?.Tags ?? [], old?.LastSyncedAt, exception.Message));
                    changed |= old?.Error != exception.Message;
                }
            }

            if (staleOnly && !changed && statuses.Count == previous.Sources.Count) {
                return new RouterRuleSetRefreshResponse {
                    Failed = statuses.Count(status => status.Error is not null)
                };
            }

            next.Sources = statuses;
            var required = ResolveRequired(sources, ToResponse(next), references);
            // A lazy fetch can change tag ownership. Resolve again before retaining or building any artifacts.
            while (true) {
                var reindexed = false;
                foreach (var (tag, winner) in required) {
                    var source = winner.Source;
                    if (prepared.ContainsKey(source.Id) || FindCachedArtifact(tag, source.Id) is not null) continue;
                    try {
                        var sourceData = await PrepareAsync(source);
                        var statusIndex = statuses.FindIndex(status => status.SourceId == source.Id);
                        statuses[statusIndex] = CreateStatus(source, sourceData.Tags, now, null);
                        refreshedSourceIds.Add(source.Id);
                        reindexed = true;
                    }
                    catch (Exception exception) when (IsSourceError(exception)) {
                        throw new RouterRuleSetSynchronizationException(
                            $"Rule set '{tag}' could not be prepared from '{source.GetDisplayName()}': {exception.Message}",
                            exception);
                    }
                }

                if (!reindexed) break;
                required = ResolveRequired(sources, ToResponse(next), references);
            }

            foreach (var (tag, winner) in required) {
                var source = winner.Source;
                var sourceStatus = statuses.First(status => status.SourceId == source.Id);
                var cached = FindCachedArtifact(tag, source.Id);
                if (cached is not null && !refreshedSourceIds.Contains(source.Id)) {
                    artifacts.Add(cached);
                    continue;
                }

                try {
                    var built = await prepared[source.Id].CompileAsync(tag, cancellationToken);
                    await using var file = RouterRuleSetStore.OpenRead(built.Path);
                    var hash = Convert.ToHexStringLower(await SHA256.HashDataAsync(file, cancellationToken));
                    paths.TryAdd(hash, built.Path);
                    artifacts.Add(new RouterRuleSetArtifact {
                        Tag = tag,
                        SourceId = source.Id,
                        Sha256 = hash,
                        Format = built.Format,
                        SizeBytes = file.Length,
                        UpdatedAt = now
                    });
                }
                catch (Exception exception) when (exception is not RouterRuleSetSynchronizationException &&
                                                  IsSourceError(exception)) {
                    logger.LogWarning(exception, "Failed to prepare router rule-set tag {Tag} from {SourceName}",
                        tag, source.GetDisplayName());
                    statuses[statuses.IndexOf(sourceStatus)] = CreateStatus(source, sourceStatus.Tags,
                        sourceStatus.LastSyncedAt, exception.Message);
                    if (cached is null) {
                        throw new RouterRuleSetSynchronizationException(
                            $"Rule set '{tag}' could not be prepared from '{source.GetDisplayName()}': {exception.Message}",
                            exception);
                    }

                    artifacts.Add(cached);
                }
            }

            next.Artifacts = artifacts;
            await store.SaveAsync(snapshot, next, paths, cancellationToken);
            var failed = statuses.Count(status => status.Error is not null);
            return new RouterRuleSetRefreshResponse { Refreshed = refreshedSourceIds.Count, Failed = failed };

            RouterRuleSetArtifact? FindCachedArtifact(string tag, Guid sourceId) {
                var artifact = previousArtifacts.GetValueOrDefault(tag);
                return artifact?.SourceId == sourceId &&
                       previousStatuses.GetValueOrDefault(sourceId)?.Fingerprint ==
                       statuses.First(status => status.SourceId == sourceId).Fingerprint
                    ? artifact
                    : null;
            }

            async Task<RouterPreparedRuleSetSource> PrepareAsync(RouterRuleSetSource source) {
                workingDirectory ??= Path.Combine(directory, $"prepare-{Guid.NewGuid():N}");
                var sourceDirectory = Path.Combine(workingDirectory, source.Id.ToString("N"));
                Directory.CreateDirectory(sourceDirectory);
                var result = await preparer.PrepareAsync(source, sourceDirectory, cancellationToken);
                prepared.Add(source.Id, result);
                return result;
            }
        }
        finally {
            if (workingDirectory is not null) Directory.Delete(workingDirectory, true);
        }
    }

    public async Task<IReadOnlyList<RouterRuntimeRuleSet>> MaterializeAsync(IReadOnlyList<RouterRuleSetSource> sources,
        string directory, IEnumerable<RouterRuleSetReference> references, CancellationToken cancellationToken) {
        var index = await store.LoadAsync(cancellationToken);
        var response = ToResponse(index);
        var required = ResolveRequired(sources, response, references);
        var artifacts = index.Artifacts.ToDictionary(artifact => artifact.Tag, StringComparer.OrdinalIgnoreCase);
        var statuses = response.Sources.ToDictionary(status => status.SourceId);
        var materialized = new List<RouterRuntimeRuleSet>(required.Count);
        foreach (var (tag, winner) in required) {
            if (!artifacts.TryGetValue(tag, out var artifact) || artifact.SourceId != winner.Source.Id ||
                statuses.GetValueOrDefault(artifact.SourceId)?.Fingerprint !=
                RouterRuleSetSourceFingerprint.Compute(winner.Source))
                throw new InvalidOperationException(
                    $"Rule-set artifact '{tag}' is missing for '{winner.Source.GetDisplayName()}'");
            var path = await store.MaterializeAsync(artifact, directory, cancellationToken);
            materialized.Add(new RouterRuntimeRuleSet(tag, artifact.Format, path));
        }

        PruneLocalCache(directory, index.Artifacts);
        return materialized;
    }

    private void PruneLocalCache(string directory, IReadOnlyList<RouterRuleSetArtifact> artifacts) {
        if (!Directory.Exists(directory)) return;
        var active = artifacts.Select(artifact => artifact.Sha256).ToHashSet(StringComparer.Ordinal);
        var cutoff = DateTime.UtcNow - RefreshInterval;
        foreach (var path in Directory.EnumerateFiles(directory)) {
            if (Path.GetExtension(path) is not (".srs" or ".json")) continue;
            var hash = Path.GetFileNameWithoutExtension(path);
            if (hash.Length != 64 || !hash.All(char.IsAsciiHexDigitLower) || active.Contains(hash) ||
                File.GetLastWriteTimeUtc(path) >= cutoff) continue;
            try {
                File.Delete(path);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) {
                logger.LogWarning(exception, "Could not remove unused local rule-set artifact {Hash}", hash);
            }
        }
    }

    private static IReadOnlyDictionary<string, RouterRuleSetResolvedTag> ResolveRequired(
        IReadOnlyList<RouterRuleSetSource> sources, RouterRuleSetIndexResponse index,
        IEnumerable<RouterRuleSetReference> references) {
        try {
            return RouterRuleSetTagResolver.ResolveRequired(RouterRuleSetTagResolver.Resolve(sources, index),
                references);
        }
        catch (InvalidOperationException exception) {
            throw new RouterRuleSetSynchronizationException(exception.Message, exception);
        }
    }

    private static RouterRuleSetIndexResponse ToResponse(EntityRouterRuleSetIndex index) {
        return new RouterRuleSetIndexResponse {
            Sources = index.SourceFingerprints is not { Count: > 0 } fingerprints
                ? index.Sources
                : index.Sources.Select(status => status.Fingerprint is not null
                    ? status
                    : new RouterRuleSetSourceStatus {
                        SourceId = status.SourceId,
                        SourceName = status.SourceName,
                        LastSyncedAt = status.LastSyncedAt,
                        Error = status.Error,
                        Tags = status.Tags,
                        SupportsAttributes = status.SupportsAttributes,
                        SupportsPrebuiltAttributes = status.SupportsPrebuiltAttributes,
                        Fingerprint = fingerprints.GetValueOrDefault(status.SourceId)
                    }).ToArray(),
            Artifacts = index.Artifacts
        };
    }

    private static RouterRuleSetSourceStatus CreateStatus(RouterRuleSetSource source,
        IReadOnlyList<RouterRuleSetTag> tags, DateTimeOffset? lastSynced, string? error) {
        return new RouterRuleSetSourceStatus {
            SourceId = source.Id,
            SourceName = source.GetDisplayName(),
            Fingerprint = RouterRuleSetSourceFingerprint.Compute(source),
            Tags = tags,
            LastSyncedAt = lastSynced,
            Error = error,
            SupportsAttributes = tags.Any(tag => tag.SupportsAttributes),
            SupportsPrebuiltAttributes = tags.Any(tag => tag.SupportsPrebuiltAttributes)
        };
    }

    private static bool IsSourceError(Exception exception) {
        return exception is HttpRequestException or IOException or
                   InvalidDataException or JsonException
                   or FormatException or TimeoutException
                   or InvalidOperationException or
                   RouterRuleSetSynchronizationException
                   or Win32Exception ||
               (exception is OperationCanceledException cancellation &&
                cancellation.InnerException is TimeoutException);
    }

    internal static async Task<HttpResponseMessage> SendWithRedirectsAsync(HttpClient client, Uri uri,
        CancellationToken cancellationToken, Action<HttpRequestMessage>? configureRequest = null) {
        if (uri.Scheme != Uri.UriSchemeHttps)
            throw new HttpRequestException("Rule-set downloads require HTTPS");

        for (var redirects = 0;; redirects++) {
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            configureRequest?.Invoke(request);
            var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
                cancellationToken);
            if (!IsRedirect(response.StatusCode)) return response;

            var location = response.Headers.Location;
            if (location is null || redirects == 3) {
                response.Dispose();
                throw new HttpRequestException("Rule-set download exceeded the HTTPS redirect limit");
            }

            var next = location.IsAbsoluteUri ? location : new Uri(uri, location);
            response.Dispose();
            if (next.Scheme != Uri.UriSchemeHttps)
                throw new HttpRequestException("Rule-set redirects must remain on HTTPS");
            uri = next;
        }
    }

    private static bool IsRedirect(HttpStatusCode statusCode) {
        return statusCode is HttpStatusCode.MovedPermanently or
            HttpStatusCode.Redirect or HttpStatusCode.RedirectMethod or HttpStatusCode.TemporaryRedirect or
            HttpStatusCode.PermanentRedirect;
    }
}