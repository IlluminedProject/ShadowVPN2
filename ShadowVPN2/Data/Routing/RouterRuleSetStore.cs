using System.Security.Cryptography;
using Raven.Client.Documents;
using Raven.Client.Documents.Conventions;
using Raven.Client.Documents.Session;
using Raven.Client.Exceptions;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Cluster;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
using SessionOptions = Raven.Client.Documents.Session.SessionOptions;

namespace ShadowVPN2.Data.Routing;

public sealed class RouterRuleSetStore(IDocumentStore documentStore) {
    private const string StagedPrefix = EntityRouterRuleSetBlob.DocumentPrefix + "staged/";
    private const string StagedAttachment = "data";
    private static readonly TimeSpan CacheRetention = TimeSpan.FromHours(24);

    internal async Task<IDocumentStore> GetCoordinatorAsync(CancellationToken token) {
        // Stage attachment data on the leader, then publish the index through Raft.
        var topology = await documentStore.Maintenance.Server.SendAsync(new GetClusterTopologyOperation(), token);
        if (topology.Leader == topology.NodeTag || topology.Topology.Members.Count == 0)
            return documentStore;
        if (topology.Leader is not { Length: > 0 } leader ||
            !topology.Topology.Members.TryGetValue(leader, out var url))
            throw new InvalidOperationException("The RavenDB cluster has no leader for rule-set synchronization");

        return new DocumentStore {
            Urls = [url], Database = documentStore.Database, Certificate = documentStore.Certificate,
            Conventions = new DocumentConventions {
                DisableTopologyUpdates = true, DisposeCertificate = false,
                Serialization = documentStore.Conventions.Serialization,
                CreateHttpClient = documentStore.Conventions.CreateHttpClient,
                HttpClientType = documentStore.Conventions.HttpClientType
            }
        }.Initialize();
    }

    internal void ReleaseCoordinator(IDocumentStore coordinator) {
        if (!ReferenceEquals(coordinator, documentStore)) coordinator.Dispose();
    }

    internal async Task<EntityRouterRuleSetIndex> LoadAsync(CancellationToken cancellationToken) {
        using var session = documentStore.OpenAsyncSession();
        return await session.LoadAsync<EntityRouterRuleSetIndex>(EntityRouterRuleSetIndex.DocumentId, cancellationToken)
               ?? new EntityRouterRuleSetIndex();
    }

    internal Task<Snapshot> LoadLocalSnapshotAsync(CancellationToken cancellationToken) {
        return LoadSnapshotAsync(documentStore, cancellationToken);
    }

    internal static async Task<Snapshot> LoadSnapshotAsync(IDocumentStore store, CancellationToken cancellationToken) {
        using var session = store.OpenAsyncSession();
        var configuration = await session.LoadAsync<EntityGlobalConfiguration>(
            EntityGlobalConfiguration.ConfigurationDocumentId, cancellationToken);
        var index = await session.LoadAsync<EntityRouterRuleSetIndex>(EntityRouterRuleSetIndex.DocumentId,
            cancellationToken);
        return new Snapshot(configuration ?? new EntityGlobalConfiguration(),
            configuration is null ? null : session.Advanced.GetChangeVectorFor(configuration),
            index ?? new EntityRouterRuleSetIndex(),
            index is null ? null : session.Advanced.GetChangeVectorFor(index));
    }

    internal static async Task<IReadOnlyDictionary<string, string>> StageAsync(IDocumentStore coordinator,
        IReadOnlyDictionary<string, string> paths, CancellationToken token) {
        var staged = new Dictionary<string, string>(paths.Count, StringComparer.Ordinal);
        if (paths.Count == 0) return staged;

        // Cluster-wide sessions cannot write attachments. Each staging batch uses new, immutable blob IDs.
        using var session = coordinator.OpenAsyncSession();
        // A lagging replica can materialize the attachment after normal replication catches up.
        session.Advanced.WaitForReplicationAfterSaveChanges(TimeSpan.FromSeconds(4), false,
            majority: true);
        var streams = new List<FileStream>(paths.Count);
        var batch = Guid.NewGuid();
        try {
            foreach (var (hash, path) in paths) {
                var id = $"{StagedPrefix}{batch:N}/{hash}";
                staged.Add(hash, id);
                await session.StoreAsync(new EntityRouterRuleSetBlob { Id = id }, id, token);
                var stream = OpenRead(path);
                streams.Add(stream);
                session.Advanced.Attachments.Store(id, StagedAttachment, stream);
            }

            await session.SaveChangesAsync(token);
            return staged;
        }
        finally {
            foreach (var stream in streams) await stream.DisposeAsync();
        }
    }

    internal static async Task SaveAsync(IDocumentStore coordinator, Snapshot snapshot,
        IReadOnlyDictionary<string, string>? staged, IReadOnlyCollection<string> removedHashes,
        CancellationToken token, bool guardConfiguration = false) {
        using var session = coordinator.OpenAsyncSession(new SessionOptions
            { TransactionMode = TransactionMode.ClusterWide });
        var index = snapshot.Index;
        var current = await session.LoadAsync<EntityRouterRuleSetIndex>(index.Id, token);
        if ((current is null ? null : session.Advanced.GetChangeVectorFor(current)) != snapshot.IndexChangeVector)
            throw new ConcurrencyException("Rule-set index changed during synchronization");

        if (guardConfiguration) {
            var configuration = await session.LoadAsync<EntityGlobalConfiguration>(snapshot.Configuration.Id, token);
            if ((configuration is null ? null : session.Advanced.GetChangeVectorFor(configuration)) !=
                snapshot.ConfigurationChangeVector)
                throw new ConcurrencyException("Global configuration changed during rule-set pruning");
            if (configuration is null) {
                configuration = snapshot.Configuration;
                await session.StoreAsync(configuration, configuration.Id, token);
            }

            // Include the configuration's atomic guard in the same Raft transaction as deletion.
            session.Advanced.GetMetadataFor(configuration)["RouterRuleSetPruneGeneration"] = index.ContentGeneration;
        }

        if (staged is { Count: > 0 } || removedHashes.Count > 0) {
            var liveHashes = index.Artifacts.Select(artifact => artifact.Sha256).ToHashSet(StringComparer.Ordinal);
            var map = new Dictionary<string, string>(index.BlobIds, StringComparer.Ordinal);
            foreach (var hash in removedHashes) {
                if (liveHashes.Contains(hash)) continue;
                session.Delete(map.Remove(hash, out var oldId) ? oldId : BlobId(hash));
            }

            if (staged is not null) {
                foreach (var (hash, id) in staged) {
                    if (map.TryGetValue(hash, out var oldId)) session.Delete(oldId);
                    else if (current?.Artifacts.Any(artifact => artifact.Sha256 == hash) == true)
                        session.Delete(BlobId(hash));
                    map[hash] = id;
                }
            }

            index.BlobIds = map;
        }

        if (current is null) await session.StoreAsync(index, index.Id, token);
        else current.Apply(index);
        await session.SaveChangesAsync(token);
    }

    internal static async Task CollectAbandonedBlobsAsync(IDocumentStore coordinator, CancellationToken token) {
        var cutoff = DateTime.UtcNow - CacheRetention;
        using var session = coordinator.OpenAsyncSession(new SessionOptions
            { TransactionMode = TransactionMode.ClusterWide });
        var index = await session.LoadAsync<EntityRouterRuleSetIndex>(EntityRouterRuleSetIndex.DocumentId, token);
        var live = index?.BlobIds.Values.ToHashSet(StringComparer.Ordinal) ?? [];
        var blobs = await session.Advanced.LoadStartingWithAsync<EntityRouterRuleSetBlob>(StagedPrefix,
            pageSize: int.MaxValue, token: token);
        var removed = false;
        foreach (var blob in blobs) {
            // A staging batch is published only while its three-minute lease is valid.
            if (live.Contains(blob.Id) || session.Advanced.GetLastModifiedFor(blob) >= cutoff) continue;
            session.Delete(blob);
            removed = true;
        }

        if (!removed) return;

        // A replica that has not applied the latest index write must not delete its blobs.
        if (index is null) {
            index = new EntityRouterRuleSetIndex();
            await session.StoreAsync(index, index.Id, token);
        }

        session.Advanced.GetMetadataFor(index)["RouterRuleSetBlobCollectionAt"] = DateTimeOffset.UtcNow;
        await session.SaveChangesAsync(token);
    }

    internal async Task<string> MaterializeAsync(RouterRuleSetArtifact artifact, string directory,
        CancellationToken cancellationToken, string? stagedBlobId = null) {
        var blobId = stagedBlobId ?? BlobId(artifact.Sha256);
        var name = stagedBlobId is null ? AttachmentName(artifact.Format) : StagedAttachment;
        var destination = Path.Combine(directory, artifact.Sha256 + Path.GetExtension(AttachmentName(artifact.Format)));
        if (await MatchesHashAsync(destination, artifact, cancellationToken)) return destination;

        using var session = documentStore.OpenAsyncSession();
        using var attachment = await session.Advanced.Attachments.GetAsync(blobId, name, cancellationToken)
                               ?? throw new InvalidOperationException(
                                   $"Rule-set artifact '{artifact.Tag}' is missing in RavenDB");
        Directory.CreateDirectory(directory);
        var temporary = Path.Combine(directory, $"{artifact.Sha256}.{Guid.NewGuid():N}.tmp");
        try {
            await using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                             81920, FileOptions.Asynchronous)) {
                await attachment.Stream.CopyToAsync(file, cancellationToken);
                if (file.Length != artifact.SizeBytes)
                    throw new InvalidDataException($"Rule-set artifact '{artifact.Tag}' has an unexpected length");
            }

            if (!await MatchesHashAsync(temporary, artifact, cancellationToken))
                throw new InvalidDataException($"Rule-set artifact '{artifact.Tag}' has an unexpected SHA-256");
            File.Move(temporary, destination, true);
            return destination;
        }
        finally {
            File.Delete(temporary);
        }
    }

    private static async Task<bool> MatchesHashAsync(string path, RouterRuleSetArtifact artifact,
        CancellationToken cancellationToken) {
        try {
            await using var file = OpenRead(path);
            return file.Length == artifact.SizeBytes &&
                   Convert.ToHexStringLower(await SHA256.HashDataAsync(file, cancellationToken)) == artifact.Sha256;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) {
            return false;
        }
    }

    internal static FileStream OpenRead(string path) {
        return new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.Read | FileShare.Delete,
            81920, FileOptions.Asynchronous | FileOptions.SequentialScan);
    }

    private static string BlobId(string hash) {
        if (hash.Length != 64 || hash.Any(character => !char.IsAsciiHexDigitLower(character)))
            throw new InvalidDataException("Rule-set artifact SHA-256 must contain 64 lowercase hexadecimal digits");

        return EntityRouterRuleSetBlob.DocumentPrefix + hash;
    }

    private static string AttachmentName(RouterRuleSetFormat format) {
        return format switch {
            RouterRuleSetFormat.Binary => "data.srs",
            RouterRuleSetFormat.Source => "data.json",
            _ => throw new ArgumentOutOfRangeException(nameof(format))
        };
    }

    internal sealed record Snapshot(
        EntityGlobalConfiguration Configuration,
        string? ConfigurationChangeVector,
        EntityRouterRuleSetIndex Index,
        string? IndexChangeVector);
}