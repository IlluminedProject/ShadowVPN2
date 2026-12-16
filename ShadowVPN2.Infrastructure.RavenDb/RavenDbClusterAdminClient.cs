using System.Security.Cryptography.X509Certificates;
using Raven.Client.Documents;
using Raven.Client.Documents.Conventions;
using Raven.Client.Exceptions;
using Raven.Client.Http;
using Raven.Client.ServerWide.Commands;
using Raven.Client.ServerWide.Operations;
using Sparrow.Json;

namespace ShadowVPN2.Infrastructure.RavenDb;

/// <summary>
///     Client for RavenDB cluster administrative HTTP operations not covered by official client SDK.
/// </summary>
public sealed class RavenDbClusterAdminClient(
    IDocumentStore documentStore,
    ILogger<RavenDbClusterAdminClient> logger) {
    /// <summary>
    ///     Adds a server node to the RavenDB cluster topology.
    /// </summary>
    /// <param name="nodeAddress">Full URL of the node to add (e.g., https://100.64.0.11:8888)</param>
    /// <param name="nodeTag">Cluster node tag (e.g., NAA, NAB)</param>
    /// <param name="clientCertificate">Client certificate for authentication</param>
    /// <param name="peerCertificates">Trusted peer certificates for server validation</param>
    /// <param name="expectedThumbprint">Expected thumbprint of the joining node</param>
    /// <param name="certificateMatcher">Function to validate server certificate against peer pins</param>
    /// <param name="cancellationToken">Cancellation token</param>
    public async Task AddNodeToClusterAsync(
        string nodeAddress,
        string nodeTag,
        IReadOnlySet<string> activeNodeUrls,
        X509Certificate2 clientCertificate,
        X509Certificate2[] peerCertificates,
        string expectedThumbprint,
        Func<X509Certificate2, X509Certificate2, bool> certificateMatcher,
        CancellationToken cancellationToken = default) {
        var normalizedNodeAddress = nodeAddress.TrimEnd('/');
        var topology = await GetLeaderTopologyAsync(documentStore, cancellationToken);
        var existingNode = topology.Topology.AllNodes.FirstOrDefault(member =>
            string.Equals(member.Value.TrimEnd('/'), normalizedNodeAddress, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrEmpty(existingNode.Key) && existingNode.Key != nodeTag &&
            activeNodeUrls.Contains(normalizedNodeAddress)) {
            throw new InvalidOperationException(
                $"RavenDB URL {normalizedNodeAddress} is already assigned to active node {existingNode.Key}; " +
                $"refusing to replace it with {nodeTag}");
        }

        if (existingNode.Key == nodeTag) {
            logger.LogInformation("Node {NodeTag} already exists in RavenDB cluster topology", nodeTag);
            return;
        }

        if (!string.IsNullOrEmpty(existingNode.Key)) {
            logger.LogWarning("Removing stale RavenDB node {NodeTag} for URL {NodeUrl}", existingNode.Key,
                normalizedNodeAddress);
            await RemoveNodeFromClusterAsync(existingNode.Key, clientCertificate, peerCertificates,
                certificateMatcher, cancellationToken);
            for (var attempt = 0; attempt < 10; attempt++) {
                topology = await GetLeaderTopologyAsync(documentStore, cancellationToken);
                if (!topology.Topology.AllNodes.ContainsKey(existingNode.Key))
                    break;
                await Task.Delay(TimeSpan.FromMilliseconds(500), cancellationToken);
            }
        }

        logger.LogInformation("Adding node {NodeUrl} with tag {NodeTag} to RavenDB cluster", normalizedNodeAddress,
            nodeTag);

        using var httpClient = CreateAuthenticatedClient(clientCertificate, peerCertificates, certificateMatcher);
        var ravenUrl = documentStore.Urls.First();
        var requestUrl =
            $"{ravenUrl}/admin/cluster/node?url={Uri.EscapeDataString(nodeAddress.TrimEnd('/'))}" +
            $"&tag={Uri.EscapeDataString(nodeTag)}" +
            $"&expectedThumbprint={expectedThumbprint}";
        using var response = await httpClient.PutAsync(requestUrl, null, cancellationToken);
        if (!response.IsSuccessStatusCode) {
            var errorBody = await response.Content.ReadAsStringAsync(cancellationToken);
            throw new InvalidOperationException(
                $"Failed to add node to cluster: {response.StatusCode} {errorBody}");
        }
    }


    public async Task<string> WaitForClusterMembershipAsync(IDocumentStore clusterStore, string nodeAddress,
        CancellationToken cancellationToken = default) {
        var normalizedNodeAddress = nodeAddress.TrimEnd('/');
        while (true) {
            cancellationToken.ThrowIfCancellationRequested();
            var topology = await clusterStore.Maintenance.Server.SendAsync(
                new GetClusterTopologyOperation(), cancellationToken);
            if (!string.IsNullOrEmpty(topology.Leader) && topology.NodeTag != topology.Leader &&
                topology.Topology.Members.TryGetValue(topology.Leader, out var leaderUrl)) {
                using var leaderStore = CreateLeaderStore(clusterStore, leaderUrl);
                topology = await leaderStore.Maintenance.Server.SendAsync(
                    new GetClusterTopologyOperation(), cancellationToken);
            }

            var member = topology.Topology.Members.FirstOrDefault(candidate =>
                string.Equals(candidate.Value.TrimEnd('/'), normalizedNodeAddress,
                    StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrEmpty(member.Key) &&
                (member.Key == topology.NodeTag ||
                 (topology.Status.TryGetValue(member.Key, out var status) && status.Connected)))
                return member.Key;

            logger.LogInformation("Waiting for RavenDB cluster membership for node at {NodeUrl}",
                normalizedNodeAddress);
            await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken);
        }
    }

    public async Task AddDatabaseNodeAsync(IDocumentStore targetStore, string databaseName, string nodeTag,
        CancellationToken cancellationToken = default) {
        for (var attempt = 0;; attempt++) {
            var record = await targetStore.Maintenance.Server.SendAsync(
                new GetDatabaseRecordOperation(databaseName), cancellationToken);
            if (record?.Topology.RelevantFor(nodeTag) == true) {
                logger.LogInformation("Node {NodeTag} is already in database {DatabaseName} topology", nodeTag,
                    databaseName);
                return;
            }

            try {
                await targetStore.Maintenance.Server.SendAsync(new AddDatabaseNodeOperation(databaseName, nodeTag),
                    cancellationToken);
                break;
            }
            catch (RavenException ex) when (attempt < 9 &&
                                            ex.ToString().Contains("is not part of the cluster",
                                                StringComparison.Ordinal)) {
                await Task.Delay(TimeSpan.FromMilliseconds(500), cancellationToken);
            }
        }

        logger.LogInformation("Added node {NodeTag} to database {DatabaseName} topology", nodeTag, databaseName);
    }

    /// <summary>
    ///     Removes a server node from the RavenDB cluster topology.
    /// </summary>
    /// <param name="nodeTag">Cluster node tag to remove</param>
    /// <param name="clientCertificate">Client certificate for authentication</param>
    /// <param name="peerCertificates">Trusted peer certificates for server validation</param>
    /// <param name="certificateMatcher">Function to validate server certificate against peer pins</param>
    /// <param name="cancellationToken">Cancellation token</param>
    public async Task RemoveNodeFromClusterAsync(
        string nodeTag,
        X509Certificate2 clientCertificate,
        X509Certificate2[] peerCertificates,
        Func<X509Certificate2, X509Certificate2, bool> certificateMatcher,
        CancellationToken cancellationToken = default) {
        logger.LogInformation("Removing node {NodeTag} from RavenDB cluster topology", nodeTag);

        using var httpClient = CreateAuthenticatedClient(clientCertificate, peerCertificates, certificateMatcher);
        var ravenUrl = documentStore.Urls.First();
        var requestUrl = $"{ravenUrl}/admin/cluster/node?nodeTag={Uri.EscapeDataString(nodeTag)}";

        using var response = await httpClient.DeleteAsync(requestUrl, cancellationToken);
        if (!response.IsSuccessStatusCode) {
            var errorBody = await response.Content.ReadAsStringAsync(cancellationToken);
            throw new InvalidOperationException(
                $"Failed to remove node from cluster: {response.StatusCode} {errorBody}");
        }

        logger.LogInformation("Successfully removed node {NodeTag} from RavenDB cluster", nodeTag);
    }

    private static async Task<ClusterTopologyResponse> GetLeaderTopologyAsync(
        IDocumentStore store, CancellationToken cancellationToken) {
        var topology = await store.Maintenance.Server.SendAsync(
            new GetClusterTopologyOperation(), cancellationToken);
        if (string.IsNullOrEmpty(topology.Leader) || topology.NodeTag == topology.Leader ||
            !topology.Topology.Members.TryGetValue(topology.Leader, out var leaderUrl))
            return topology;

        using var leaderStore = CreateLeaderStore(store, leaderUrl);
        return await leaderStore.Maintenance.Server.SendAsync(
            new GetClusterTopologyOperation(), cancellationToken);
    }

    private static IDocumentStore CreateLeaderStore(IDocumentStore store, string leaderUrl) {
        return new DocumentStore {
            Urls = [leaderUrl], Certificate = store.Certificate,
            Conventions = new DocumentConventions {
                DisableTopologyUpdates = true, DisableTopologyCache = true, DisposeCertificate = false,
                CreateHttpClient = store.Conventions.CreateHttpClient,
                HttpClientType = store.Conventions.HttpClientType
            }
        }.Initialize();
    }

    private static HttpClient CreateAuthenticatedClient(
        X509Certificate2 certificate,
        X509Certificate2[] peerPins,
        Func<X509Certificate2, X509Certificate2, bool> certificateMatcher) {
        var handler = new HttpClientHandler();
        handler.ClientCertificates.Add(certificate);
        handler.ServerCertificateCustomValidationCallback = (request, remote, _, _) => {
            if (remote == null)
                return false;

            foreach (var pin in peerPins) {
                if (certificateMatcher(remote, pin) && pin.MatchesHostname(request.RequestUri!.Host, false, false))
                    return true;
            }

            return false;
        };

        return new HttpClient(handler);
    }
}

internal sealed class GetClusterTopologyOperation : IServerOperation<ClusterTopologyResponse> {
    public RavenCommand<ClusterTopologyResponse> GetCommand(DocumentConventions conventions,
        JsonOperationContext context) {
        return new GetClusterTopologyCommand();
    }
}