using System.Security.Cryptography;
using Raven.Client.Documents;
using Raven.Client.Documents.Session;
using Raven.Client.Exceptions;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
using SessionOptions = Raven.Client.Documents.Session.SessionOptions;

namespace ShadowVPN2.Data.Routing;

public sealed class RouterRuleSetStore(IDocumentStore documentStore) {
    internal async Task<EntityRouterRuleSetIndex> LoadAsync(CancellationToken cancellationToken) {
        using var session = documentStore.OpenAsyncSession();
        return await session.LoadAsync<EntityRouterRuleSetIndex>(EntityRouterRuleSetIndex.DocumentId, cancellationToken)
               ?? new EntityRouterRuleSetIndex();
    }

    internal async Task<Snapshot> LoadSnapshotAsync(CancellationToken cancellationToken) {
        using var session = documentStore.OpenAsyncSession();
        var configuration = await session.LoadAsync<EntityGlobalConfiguration>(
            EntityGlobalConfiguration.ConfigurationDocumentId, cancellationToken);
        var index = await session.LoadAsync<EntityRouterRuleSetIndex>(EntityRouterRuleSetIndex.DocumentId,
            cancellationToken);
        return new Snapshot(configuration ?? new EntityGlobalConfiguration(),
            configuration is null ? string.Empty : session.Advanced.GetChangeVectorFor(configuration),
            index ?? new EntityRouterRuleSetIndex(),
            index is null ? string.Empty : session.Advanced.GetChangeVectorFor(index));
    }

    internal async Task SaveAsync(Snapshot snapshot, EntityRouterRuleSetIndex index,
        IReadOnlyDictionary<string, string> artifactPathsByHash, CancellationToken cancellationToken) {
        using var session = documentStore.OpenAsyncSession(new SessionOptions {
            OptimisticConcurrencyMode = OptimisticConcurrencyMode.Writes
        });
        // Include the configuration revision in the same batch as the index and attachments.
        await session.StoreAsync(snapshot.Configuration, snapshot.ConfigurationChangeVector,
            snapshot.Configuration.Id, cancellationToken);
        await session.StoreAsync(index, snapshot.IndexChangeVector, index.Id, cancellationToken);

        var artifactsByBlob = index.Artifacts.ToLookup(artifact => BlobId(artifact.Sha256), StringComparer.Ordinal);
        var existingBlobs = await session.Advanced.LoadStartingWithAsync<EntityRouterRuleSetBlob>(
            EntityRouterRuleSetBlob.DocumentPrefix, pageSize: int.MaxValue, token: cancellationToken);
        var blobs = new Dictionary<string, EntityRouterRuleSetBlob>(StringComparer.OrdinalIgnoreCase);
        foreach (var blob in existingBlobs) {
            if (artifactsByBlob.Contains(blob.Id)) blobs.Add(blob.Id, blob);
            else session.Delete(blob);
        }

        var streams = new List<FileStream>();
        try {
            foreach (var group in artifactsByBlob) {
                var blob = blobs.GetValueOrDefault(group.Key);
                var attachments = blob is null ? null : session.Advanced.Attachments.GetNames(blob);
                foreach (var artifact in group.DistinctBy(artifact => artifact.Format)) {
                    var name = AttachmentName(artifact.Format);
                    if (attachments?.Any(attachment => attachment.Name == name) == true) continue;
                    if (!artifactPathsByHash.TryGetValue(artifact.Sha256, out var path))
                        throw new ConcurrencyException($"Rule-set blob '{artifact.Sha256}' is missing");
                    if (blob is null) {
                        blob = new EntityRouterRuleSetBlob { Id = group.Key };
                        await session.StoreAsync(blob, blob.Id, cancellationToken);
                    }

                    var stream = OpenRead(path);
                    streams.Add(stream);
                    session.Advanced.Attachments.Store(blob.Id, name, stream);
                }
            }

            await session.SaveChangesAsync(cancellationToken);
        }
        finally {
            foreach (var stream in streams) await stream.DisposeAsync();
        }
    }

    internal async Task<string> MaterializeAsync(RouterRuleSetArtifact artifact, string directory,
        CancellationToken cancellationToken) {
        var blobId = BlobId(artifact.Sha256);
        var name = AttachmentName(artifact.Format);
        var destination = Path.Combine(directory, artifact.Sha256 + Path.GetExtension(name));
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
        string ConfigurationChangeVector,
        EntityRouterRuleSetIndex Index,
        string IndexChangeVector);
}