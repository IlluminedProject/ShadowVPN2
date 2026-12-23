using System.ComponentModel;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Raven.Client.Documents;
using Raven.Client.Exceptions;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Exceptions;
using RouterConfiguration = ShadowVPN2.Entities.Routing.RouterConfiguration;

namespace ShadowVPN2.Data.SingBox;

public sealed class RouterRuleSetSynchronizer(
    RouterRuleSetStore store,
    RouterRuleSetSourcePreparer preparer,
    ILogger<RouterRuleSetSynchronizer> logger) {
    private static readonly TimeSpan RefreshInterval = TimeSpan.FromHours(24);
    private static readonly TimeSpan LeaseDuration = TimeSpan.FromMinutes(3);
    private static readonly TimeSpan PreferredNodeHeadStart = TimeSpan.FromSeconds(6);

    private static readonly TimeSpan[] RetryIntervals = [
        TimeSpan.FromMinutes(15), TimeSpan.FromHours(1), TimeSpan.FromHours(6), TimeSpan.FromHours(24)
    ];

    private static readonly Regex SensitiveErrorText = new(
        @"\b\w+://[^\s'""<>]+|\b(?:password|secret|token|api[_-]?key|authorization)\s*[:=]\s*[^\r\n;]+",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private readonly SemaphoreSlim slots = new(3, 3);
    private DateTimeOffset nextBlobCollection;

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
        return ToResponse(await store.LoadAsync(cancellationToken));
    }

    internal async Task<RouterRuleSetRefreshResponse> QueueRefreshAsync(RouterRuleSetRefreshRequest request,
        CancellationToken token) {
        return await WithCoordinatorAsync(async coordinator => {
            while (true) {
                var snapshot = await RouterRuleSetStore.LoadSnapshotAsync(coordinator, token);
                var index = snapshot.Index;
                var statuses = ToResponse(index).Sources.ToDictionary(status => status.SourceId);
                var requested = snapshot.Configuration.Router.RuleSetSources.Where(source => source.Enabled &&
                    (request.SourceId is null || request.SourceId == source.Id) &&
                    (!request.FailedOnly || statuses.GetValueOrDefault(source.Id)?.State ==
                        RouterRuleSetSourceSyncState.Failed)).ToArray();
                if (requested.Length == 0) return new RouterRuleSetRefreshResponse();

                var generation = ++index.RefreshGeneration;
                foreach (var source in requested) {
                    index.SourceRefreshGenerations[source.Id] = generation;
                    index.Attempts.Remove(source.Id);
                    SetStatus(index, ResetErrors(GetStatus(index, source)) with {
                        State = RouterRuleSetSourceSyncState.Pending, SyncingNodeId = null, SyncingNodeName = null,
                        SyncFingerprint = RouterRuleSetSourceFingerprint.Compute(source)
                    });
                }

                if (await TrySaveAsync(coordinator, snapshot, token))
                    return new RouterRuleSetRefreshResponse { Queued = true, QueuedSources = requested.Length };
            }
        }, token);
    }

    internal async Task<DateTimeOffset?> ReconcileAsync(Guid localNodeId, string directory, CancellationToken token) {
        if (DateTimeOffset.UtcNow < nextBlobCollection) {
            var localSnapshot = await store.LoadLocalSnapshotAsync(token);
            if (GetIdleWakeup(localSnapshot, DateTimeOffset.UtcNow) is { } wakeup) return wakeup;
        }

        return await WithCoordinatorAsync(async coordinator => {
            var snapshot = await PruneDisabledSourcesAsync(coordinator, token);
            if (DateTimeOffset.UtcNow >= nextBlobCollection) {
                await RouterRuleSetStore.CollectAbandonedBlobsAsync(coordinator, token);
                nextBlobCollection = DateTimeOffset.UtcNow.AddHours(1);
            }

            var router = snapshot.Configuration.Router;
            if (!router.RuleSetSources.Any(source => source.Enabled)) return (DateTimeOffset?)nextBlobCollection;
            var online = await GetOnlineNodesAsync(coordinator, localNodeId, token);
            var local = online[localNodeId];
            var now = DateTimeOffset.UtcNow;
            var required = ResolveRequired(router, snapshot.Index);
            var ready = new List<Task>();
            var next = nextBlobCollection;
            foreach (var source in router.RuleSetSources.Where(source => source.Enabled)) {
                var status = GetStatus(snapshot.Index, source);
                var fingerprint = RouterRuleSetSourceFingerprint.Compute(source);
                var generation = snapshot.Index.SourceRefreshGenerations.GetValueOrDefault(source.Id);
                if (!NeedsWork(snapshot.Index, source.Id, status, fingerprint, generation, required, now)) {
                    SetWakeup(status.LastSyncedAt!.Value + RefreshInterval);
                    continue;
                }

                var lease = snapshot.Index.Leases.GetValueOrDefault(source.Id);
                if (lease is not null && lease.ExpiresAt > now) {
                    SetWakeup(lease.ExpiresAt);
                    continue;
                }

                if (IsCurrentAttempt(snapshot.Index, source.Id, fingerprint, generation) &&
                    status.NextRetryAt is { } retryAt && retryAt > now) {
                    SetWakeup(retryAt);
                    continue;
                }

                var preferred = status.LastSucceededNodeId;
                var delay = preferred.HasValue && preferred != localNodeId && online.ContainsKey(preferred.Value) &&
                            (!IsCurrentAttempt(snapshot.Index, source.Id, fingerprint, generation) ||
                             status.NextRetryAt <= now || status.NodeErrors.All(error => error.NodeId != preferred)) &&
                            lease?.NodeId != preferred
                    ? PreferredNodeHeadStart
                    : TimeSpan.Zero;
                ready.Add(SyncSourceAsync(coordinator, source.Id, local, online, directory, delay, token));
            }

            await Task.WhenAll(ready);
            return next;

            void SetWakeup(DateTimeOffset deadline) {
                if (deadline < next) next = deadline;
            }
        }, token);
    }

    private DateTimeOffset? GetIdleWakeup(RouterRuleSetStore.Snapshot snapshot, DateTimeOffset now) {
        if (now >= nextBlobCollection || GetRemovedSourceIds(snapshot).Any()) return null;

        var next = nextBlobCollection;
        var router = snapshot.Configuration.Router;
        var index = snapshot.Index;
        var required = ResolveRequired(router, index);
        foreach (var source in router.RuleSetSources) {
            if (!source.Enabled) continue;
            var status = GetStatus(index, source);
            var fingerprint = RouterRuleSetSourceFingerprint.Compute(source);
            var generation = index.SourceRefreshGenerations.GetValueOrDefault(source.Id);
            if (NeedsWork(index, source.Id, status, fingerprint, generation, required, now)) return null;

            var refreshAt = status.LastSyncedAt!.Value + RefreshInterval;
            if (refreshAt < next) next = refreshAt;
        }

        return next;
    }

    private async Task SyncSourceAsync(IDocumentStore coordinator, Guid sourceId, EntityClusterNode local,
        IReadOnlyDictionary<Guid, EntityClusterNode> online, string directory, TimeSpan delay,
        CancellationToken token) {
        if (delay > TimeSpan.Zero) await Task.Delay(delay, token);
        await slots.WaitAsync(token);
        try {
            var claim = await ClaimAsync(coordinator, sourceId, local, online.Keys, token);
            if (claim is null) return;
            var (snapshot, source, lease) = claim.Value;
            var workingDirectory = Path.Combine(directory, $"prepare-{lease.ClaimId:N}");
            try {
                var artifacts = new List<RouterRuleSetArtifact>();
                var paths = new Dictionary<string, string>(StringComparer.Ordinal);
                IReadOnlyList<RouterRuleSetTag> tags = [];
                Exception? error = null;
                using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(token)) {
                    var remaining = lease.ExpiresAt - DateTimeOffset.UtcNow - TimeSpan.FromSeconds(10);
                    deadline.CancelAfter(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero);
                    try {
                        Directory.CreateDirectory(workingDirectory);
                        var prepared = await preparer.PrepareAsync(source, workingDirectory, deadline.Token);
                        tags = prepared.Tags;
                        SetStatus(snapshot.Index, WithTags(GetStatus(snapshot.Index, source), tags, lease.Fingerprint));
                        foreach (var (tag, winner) in ResolveRequired(snapshot.Configuration.Router, snapshot.Index)) {
                            if (winner.Source.Id != sourceId) continue;
                            var built = await prepared.CompileAsync(tag, deadline.Token);
                            await using var file = RouterRuleSetStore.OpenRead(built.Path);
                            var hash = Convert.ToHexStringLower(await SHA256.HashDataAsync(file, deadline.Token));
                            paths.TryAdd(hash, built.Path);
                            artifacts.Add(new RouterRuleSetArtifact {
                                Tag = tag, SourceId = sourceId, Sha256 = hash, Format = built.Format,
                                SizeBytes = file.Length, UpdatedAt = DateTimeOffset.UtcNow
                            });
                        }
                    }
                    catch (OperationCanceledException exception) when (deadline.IsCancellationRequested &&
                                                                       !token.IsCancellationRequested) {
                        error = new TimeoutException("Rule-set download or compilation exceeded its time limit",
                            exception);
                    }
                    catch (Exception exception) when (IsSourceError(exception) && !token.IsCancellationRequested) {
                        error = exception;
                    }
                }

                await WithCoordinatorAsync(async writer => {
                    var currentOnline = error is null ? online : await GetOnlineNodesAsync(writer, local.NodeId, token);
                    var staged = error is null ? await RouterRuleSetStore.StageAsync(writer, paths, token) : null;
                    await PublishAsync(writer, sourceId, lease, tags, artifacts, staged, error, currentOnline.Keys,
                        token);
                    return true;
                }, token);
            }
            finally {
                try {
                    if (Directory.Exists(workingDirectory)) Directory.Delete(workingDirectory, true);
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) {
                    logger.LogWarning(exception, "Could not remove temporary files for rule-set source {SourceId}",
                        sourceId);
                }
            }
        }
        finally {
            slots.Release();
        }
    }

    private static async Task<(RouterRuleSetStore.Snapshot Snapshot, RouterRuleSetSource Source,
        RouterRuleSetSourceLease Lease)?> ClaimAsync(IDocumentStore coordinator, Guid sourceId, EntityClusterNode local,
        IEnumerable<Guid> online, CancellationToken token) {
        while (true) {
            var snapshot = await RouterRuleSetStore.LoadSnapshotAsync(coordinator, token);
            var (router, index) = (snapshot.Configuration.Router, snapshot.Index);
            var source = router.RuleSetSources.Find(candidate => candidate.Enabled && candidate.Id == sourceId);
            if (source is null) return null;
            var status = GetStatus(index, source);
            var fingerprint = RouterRuleSetSourceFingerprint.Compute(source);
            var generation = index.SourceRefreshGenerations.GetValueOrDefault(sourceId);
            var now = DateTimeOffset.UtcNow;
            if (!NeedsWork(index, sourceId, status, fingerprint, generation, ResolveRequired(router, index), now))
                return null;

            var attempt = index.Attempts.GetValueOrDefault(sourceId);
            if (attempt is null || attempt.Fingerprint != fingerprint || attempt.Generation != generation) {
                attempt = new RouterRuleSetAttempt(fingerprint, generation);
                status = ResetErrors(status);
            }
            else if (status.NextRetryAt is { } retryAt) {
                if (retryAt > now) return null;
                status = ResetErrors(status);
            }

            index.Attempts[sourceId] = attempt;

            if (index.Leases.GetValueOrDefault(sourceId) is { } old) {
                if (old.ExpiresAt > now) return null;
                if (old.Fingerprint == fingerprint && old.Generation == generation) {
                    status = AddNodeError(status, new RouterRuleSetNodeError(old.NodeId, old.NodeName,
                        "Synchronization lease expired", "TimeoutException: Synchronization lease expired", now));
                }

                index.Leases.Remove(sourceId);
            }

            if (online.All(id => status.NodeErrors.Any(error => error.NodeId == id))) {
                SetStatus(index, FailRound(index, status, now));
                if (await TrySaveAsync(coordinator, snapshot, token)) return null;
                continue;
            }

            if (status.NodeErrors.Any(error => error.NodeId == local.NodeId)) return null;

            var lease = new RouterRuleSetSourceLease(local.NodeId, local.Name, now + LeaseDuration, generation,
                fingerprint, Guid.NewGuid());
            index.Leases[sourceId] = lease;
            SetStatus(index, status with {
                State = RouterRuleSetSourceSyncState.Syncing, LastAttemptAt = now, SyncFingerprint = fingerprint,
                SyncingNodeId = local.NodeId, SyncingNodeName = local.Name
            });
            if (await TrySaveAsync(coordinator, snapshot, token)) return (snapshot, source, lease);
        }
    }

    private async Task PublishAsync(IDocumentStore coordinator, Guid sourceId, RouterRuleSetSourceLease lease,
        IReadOnlyList<RouterRuleSetTag> tags, List<RouterRuleSetArtifact> artifacts,
        IReadOnlyDictionary<string, string>? staged,
        Exception? error, IEnumerable<Guid> online, CancellationToken token) {
        while (true) {
            var snapshot = await RouterRuleSetStore.LoadSnapshotAsync(coordinator, token);
            var (router, index) = (snapshot.Configuration.Router, snapshot.Index);
            var source = router.RuleSetSources.Find(candidate => candidate.Id == sourceId && candidate.Enabled);
            var now = DateTimeOffset.UtcNow;
            if (source is null || index.Leases.GetValueOrDefault(sourceId) != lease || lease.ExpiresAt <= now) return;

            index.Leases.Remove(sourceId);
            var status = GetStatus(index, source) with { SyncingNodeId = null, SyncingNodeName = null };
            var fingerprint = RouterRuleSetSourceFingerprint.Compute(source);
            if (fingerprint != lease.Fingerprint ||
                index.SourceRefreshGenerations.GetValueOrDefault(sourceId) != lease.Generation) {
                SetStatus(index, ResetErrors(status) with {
                    State = RouterRuleSetSourceSyncState.Pending, SyncFingerprint = fingerprint
                });
                if (await TrySaveAsync(coordinator, snapshot, token)) return;
                continue;
            }

            if (error is not null) {
                var nodeError = new RouterRuleSetNodeError(lease.NodeId, lease.NodeName, SafeMessage(error, 240),
                    DescribeError(error), now);
                status = AddNodeError(status, nodeError);
                SetStatus(index, online.All(id => status.NodeErrors.Any(item => item.NodeId == id))
                    ? FailRound(index, status, now)
                    : status with { State = RouterRuleSetSourceSyncState.Pending });
                if (!await TrySaveAsync(coordinator, snapshot, token)) continue;
                logger.LogWarning("Failed to sync rule-set source {SourceId} on node {NodeId}: {Error}",
                    sourceId, lease.NodeId, nodeError.ErrorDetails);
                return;
            }

            var removedHashes = index.Artifacts.Where(artifact => artifact.SourceId == sourceId)
                .Select(artifact => artifact.Sha256).ToArray();
            index.Artifacts = index.Artifacts.Where(artifact => artifact.SourceId != sourceId).Concat(artifacts)
                .ToArray();
            index.Attempts.Remove(sourceId);
            index.ContentGeneration++;
            SetStatus(index, WithTags(ResetErrors(status), tags, lease.Fingerprint) with {
                State = RouterRuleSetSourceSyncState.Synced, LastSyncedAt = now,
                LastSucceededNodeId = lease.NodeId, LastSucceededNodeName = lease.NodeName,
                SyncedGeneration = lease.Generation
            });
            if (await TrySaveAsync(coordinator, snapshot, token, staged, removedHashes)) return;
        }
    }

    private static async Task<RouterRuleSetStore.Snapshot> PruneDisabledSourcesAsync(IDocumentStore coordinator,
        CancellationToken token) {
        while (true) {
            var snapshot = await RouterRuleSetStore.LoadSnapshotAsync(coordinator, token);
            var index = snapshot.Index;
            var removed = GetRemovedSourceIds(snapshot).ToHashSet();
            if (removed.Count == 0) return snapshot;
            var hashes = index.Artifacts.Where(artifact => removed.Contains(artifact.SourceId))
                .Select(artifact => artifact.Sha256).ToArray();
            index.Artifacts = index.Artifacts.Where(artifact => !removed.Contains(artifact.SourceId)).ToArray();
            index.Sources = index.Sources.Where(status => !removed.Contains(status.SourceId)).ToArray();
            foreach (var id in removed) {
                index.Leases.Remove(id);
                index.Attempts.Remove(id);
                index.SourceRefreshGenerations.Remove(id);
                index.SourceFingerprints?.Remove(id);
            }

            index.ContentGeneration++;
            if (await TrySaveAsync(coordinator, snapshot, token, removed: hashes, guardConfiguration: true))
                return snapshot;
        }
    }

    private static IEnumerable<Guid> GetRemovedSourceIds(RouterRuleSetStore.Snapshot snapshot) {
        var enabled = snapshot.Configuration.Router.RuleSetSources.Where(source => source.Enabled)
            .Select(source => source.Id).ToHashSet();
        var index = snapshot.Index;
        return index.Sources.Select(source => source.SourceId)
            .Concat(index.Artifacts.Select(artifact => artifact.SourceId))
            .Concat(index.SourceRefreshGenerations.Keys).Concat(index.Leases.Keys).Concat(index.Attempts.Keys)
            .Where(id => !enabled.Contains(id));
    }

    private static bool NeedsWork(EntityRouterRuleSetIndex index, Guid id, RouterRuleSetSourceStatus status,
        string fingerprint, long generation, IReadOnlyDictionary<string, RouterRuleSetResolvedTag> required,
        DateTimeOffset now) {
        return status.LastSyncedAt is not { } synced || status.Fingerprint != fingerprint ||
               generation > status.SyncedGeneration || now - synced >= RefreshInterval ||
               index.Attempts.ContainsKey(id) || required.Any(pair => pair.Value.Source.Id == id &&
                                                                      !index.Artifacts.Any(artifact =>
                                                                          artifact.SourceId == id &&
                                                                          artifact.Tag.Equals(pair.Key,
                                                                              StringComparison.OrdinalIgnoreCase)));
    }

    private static bool IsCurrentAttempt(EntityRouterRuleSetIndex index, Guid id, string fingerprint, long generation) {
        return index.Attempts.TryGetValue(id, out var attempt) && attempt.Fingerprint == fingerprint &&
               attempt.Generation == generation;
    }

    private static RouterRuleSetSourceStatus FailRound(EntityRouterRuleSetIndex index,
        RouterRuleSetSourceStatus status, DateTimeOffset now) {
        var attempt = index.Attempts[status.SourceId];
        var retryDelay = RetryIntervals[attempt.FailedRounds];
        index.Attempts[status.SourceId] = attempt with {
            FailedRounds = Math.Min(attempt.FailedRounds + 1, RetryIntervals.Length - 1)
        };
        return status with {
            State = RouterRuleSetSourceSyncState.Failed, SyncingNodeId = null, SyncingNodeName = null,
            NextRetryAt = now + retryDelay,
            ErrorDetails = string.Join("\n\n",
                status.NodeErrors.Select(error => $"{error.NodeName}: {error.ErrorDetails}"))
        };
    }

    private static RouterRuleSetSourceStatus AddNodeError(RouterRuleSetSourceStatus status,
        RouterRuleSetNodeError error) {
        return status with {
            NodeErrors = status.NodeErrors.Where(item => item.NodeId != error.NodeId).Append(error).ToArray(),
            Error = error.Error, ErrorDetails = error.ErrorDetails
        };
    }

    private static RouterRuleSetSourceStatus ResetErrors(RouterRuleSetSourceStatus status) {
        return status with { Error = null, ErrorDetails = null, NodeErrors = [], NextRetryAt = null };
    }

    private static RouterRuleSetSourceStatus WithTags(RouterRuleSetSourceStatus status,
        IReadOnlyList<RouterRuleSetTag> tags, string fingerprint) {
        return status with {
            Fingerprint = fingerprint, Tags = tags, SupportsAttributes = tags.Any(tag => tag.SupportsAttributes),
            SupportsPrebuiltAttributes = tags.Any(tag => tag.SupportsPrebuiltAttributes)
        };
    }

    private static RouterRuleSetSourceStatus GetStatus(EntityRouterRuleSetIndex index, RouterRuleSetSource source) {
        var status = index.Sources.FirstOrDefault(item => item.SourceId == source.Id);
        if (status is null)
            return new RouterRuleSetSourceStatus { SourceId = source.Id, SourceName = source.GetDisplayName() };
        return NormalizeStatus(index, status) with { SourceName = source.GetDisplayName() };
    }

    private static void SetStatus(EntityRouterRuleSetIndex index, RouterRuleSetSourceStatus status) {
        index.Sources = index.Sources.Where(item => item.SourceId != status.SourceId).Append(status).ToArray();
    }

    private static RouterRuleSetSourceStatus NormalizeStatus(EntityRouterRuleSetIndex index,
        RouterRuleSetSourceStatus status) {
        if (status.State != RouterRuleSetSourceSyncState.Idle && status.Fingerprint is not null) return status;
        return status with {
            Fingerprint = status.Fingerprint ?? index.SourceFingerprints?.GetValueOrDefault(status.SourceId),
            State = status.State != RouterRuleSetSourceSyncState.Idle ? status.State
            : status.Error is not null ? RouterRuleSetSourceSyncState.Failed
            : status.LastSyncedAt.HasValue ? RouterRuleSetSourceSyncState.Synced : RouterRuleSetSourceSyncState.Idle
        };
    }

    private static RouterRuleSetIndexResponse ToResponse(EntityRouterRuleSetIndex index) {
        return new RouterRuleSetIndexResponse {
            Sources = index.Sources.Select(status => NormalizeStatus(index, status)).ToArray(),
            Artifacts = index.Artifacts
        };
    }

    private static IReadOnlyDictionary<string, RouterRuleSetResolvedTag> ResolveRequired(RouterConfiguration router,
        EntityRouterRuleSetIndex index) {
        return ResolveRequired(router.RuleSetSources, index, router.Rules.Where(rule => rule.Enabled)
            .SelectMany(rule => RouterRuleTargetParser.Parse(rule.TargetsText).RuleSetReferences));
    }

    private static IReadOnlyDictionary<string, RouterRuleSetResolvedTag> ResolveRequired(
        IReadOnlyList<RouterRuleSetSource> sources, EntityRouterRuleSetIndex index,
        IEnumerable<RouterRuleSetReference> references) {
        return RouterRuleSetTagResolver.ResolveRequired(RouterRuleSetTagResolver.Resolve(sources, ToResponse(index)),
            references, true);
    }

    private static async Task<IReadOnlyDictionary<Guid, EntityClusterNode>> GetOnlineNodesAsync(
        IDocumentStore coordinator, Guid localNodeId, CancellationToken token) {
        using var session = coordinator.OpenAsyncSession();
        var nodes = await session.Advanced.LoadStartingWithAsync<EntityClusterNode>("EntityClusterNodes/",
            pageSize: int.MaxValue, token: token);
        var local = nodes.FirstOrDefault(node => node.NodeId == localNodeId)
                    ?? new EntityClusterNode
                        { Id = string.Empty, Name = Environment.MachineName, NodeId = localNodeId };
        var peers = nodes.Where(node => node.NodeId != localNodeId && !node.JoinSecret.HasValue).ToArray();
        var runtime = await session.LoadAsync<EntityNodeRuntimeState>(peers.Select(node =>
            NodeStatusReporter.GetStateId(node.NodeId)), token);
        var cutoff = DateTimeOffset.UtcNow - TimeSpan.FromSeconds(90);
        var online = peers.Where(node => runtime.GetValueOrDefault(NodeStatusReporter.GetStateId(node.NodeId))
            ?.HeartbeatAt >= cutoff).ToDictionary(node => node.NodeId);
        online.Add(localNodeId, local);
        return online;
    }

    private async Task<T> WithCoordinatorAsync<T>(Func<IDocumentStore, Task<T>> action, CancellationToken token) {
        var coordinator = await store.GetCoordinatorAsync(token);
        try {
            return await action(coordinator);
        }
        finally {
            store.ReleaseCoordinator(coordinator);
        }
    }

    private static async Task<bool> TrySaveAsync(IDocumentStore coordinator, RouterRuleSetStore.Snapshot snapshot,
        CancellationToken token, IReadOnlyDictionary<string, string>? staged = null,
        IReadOnlyCollection<string>? removed = null, bool guardConfiguration = false) {
        try {
            await RouterRuleSetStore.SaveAsync(coordinator, snapshot, staged, removed ?? [], token, guardConfiguration);
            return true;
        }
        catch (ConcurrencyException) {
            return false;
        }
    }

    public async Task<IReadOnlyList<RouterRuntimeRuleSet>> MaterializeAsync(IReadOnlyList<RouterRuleSetSource> sources,
        string directory, IEnumerable<RouterRuleSetReference> references, CancellationToken cancellationToken,
        Action? onArtifactUnavailable = null) {
        var index = await store.LoadAsync(cancellationToken);
        var required = ResolveRequired(sources, index, references);
        var artifacts = index.Artifacts.ToLookup(artifact => artifact.SourceId);
        var statuses = ToResponse(index).Sources.ToDictionary(status => status.SourceId);
        var materialized = new List<RouterRuntimeRuleSet>(required.Count);
        foreach (var (tag, winner) in required) {
            var sourceId = winner.Source.Id;
            if (statuses.GetValueOrDefault(sourceId)?.Fingerprint !=
                RouterRuleSetSourceFingerprint.Compute(winner.Source))
                continue;
            var artifact = artifacts[sourceId]
                .FirstOrDefault(item => item.Tag.Equals(tag, StringComparison.OrdinalIgnoreCase));
            if (artifact is null) continue;
            try {
                var path = await store.MaterializeAsync(artifact, directory, cancellationToken,
                    index.BlobIds.GetValueOrDefault(artifact.Sha256));
                materialized.Add(new RouterRuntimeRuleSet(tag, artifact.Format, path));
            }
            catch (Exception exception) when (!cancellationToken.IsCancellationRequested &&
                                              (IsSourceError(exception) ||
                                               exception is RavenException or ArgumentException)) {
                logger.LogWarning(exception, "Could not materialize router rule set {Tag} from source {SourceId}", tag,
                    sourceId);
                onArtifactUnavailable?.Invoke();
            }
        }

        PruneLocalCache(directory, index.Artifacts);
        return materialized;
    }

    private void PruneLocalCache(string directory, IReadOnlyList<RouterRuleSetArtifact> artifacts) {
        if (!Directory.Exists(directory)) return;
        var active = artifacts.Select(artifact => artifact.Sha256).ToHashSet(StringComparer.Ordinal);
        var cutoff = DateTime.UtcNow - RefreshInterval;
        try {
            foreach (var path in Directory.EnumerateFiles(directory)) {
                if (Path.GetExtension(path) is not (".srs" or ".json")) continue;
                var hash = Path.GetFileNameWithoutExtension(path);
                if (hash.Length == 64 && hash.All(char.IsAsciiHexDigitLower) && !active.Contains(hash) &&
                    File.GetLastWriteTimeUtc(path) < cutoff)
                    File.Delete(path);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) {
            logger.LogWarning(exception, "Could not clean the local rule-set cache");
        }
    }

    private static string SafeMessage(Exception exception, int limit) {
        var message = SensitiveErrorText.Replace(exception.Message, "[redacted]").ReplaceLineEndings(" ");
        return message.Length <= limit ? message : message[..limit] + "…";
    }

    private static string DescribeError(Exception exception) {
        var lines = new List<string>();
        for (var error = exception; error is not null && lines.Count < 12; error = error.InnerException)
            lines.Add($"{error.GetType().Name}: {SafeMessage(error, 1000)}");
        return string.Join('\n', lines);
    }

    private static bool IsSourceError(Exception exception) {
        return exception is HttpRequestException or IOException or UnauthorizedAccessException or
                   InvalidDataException or JsonException or FormatException or TimeoutException or
                   InvalidOperationException or RouterRuleSetSynchronizationException or Win32Exception ||
               exception is OperationCanceledException { InnerException: TimeoutException };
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