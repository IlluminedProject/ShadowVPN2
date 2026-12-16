using System.Net;
using Raven.Client.Documents;
using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Infrastructure.Extensions;
using ShadowVPN2.Contracts.Networking;
using ShadowVPN2.Data;
using ShadowVPN2.Data.Cluster;
using ShadowVPN2.Entities;
using ShadowVPN2.Exceptions;
using ShadowVPN2.Infrastructure.Authentication;

namespace ShadowVPN2.Frontend;

public sealed class ApplicationUpdateService(
    Data.Cluster.ApplicationUpdateService updates,
    IDocumentStore documentStore,
    FrontendUserContext userContext,
    ILogger<ApplicationUpdateService> logger) : IApplicationUpdateService {
    public async Task<UpdateAvailabilityResponse> CheckAsync(CancellationToken cancellationToken = default,
        bool forceRefresh = false) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await updates.CheckAsync(cancellationToken, forceRefresh);
    }

    public async Task<ClusterUpdateResponse?> GetStatusAsync(CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await updates.GetStatusAsync(cancellationToken)
            .Then(status => AddNodeMetadataAsync(status, cancellationToken));
    }

    public async Task<IReadOnlyList<ApplicationUpdateHistoryResponse>> GetHistoryAsync(
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await updates.GetHistoryAsync(cancellationToken);
    }

    public async Task<ClusterUpdateResponse> StartAsync(bool backwardCompatible,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try {
            var status = await updates.StartAsync(backwardCompatible, cancellationToken);
            return await AddNodeMetadataAsync(status, cancellationToken).Then(response => response!);
        }
        catch (AppException exception) when (exception.StatusCode == StatusCodes.Status409Conflict) {
            logger.LogWarning(exception, "Cluster update start rejected: {Reason}", exception.Message);
            throw new ApplicationServiceException(HttpStatusCode.Conflict, exception.Message, exception);
        }
    }

    public async Task<ClusterUpdateResponse> CancelAsync(Guid updateId,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try {
            var status = await updates.CancelAsync(updateId, cancellationToken);
            return await AddNodeMetadataAsync(status, cancellationToken).Then(response => response!);
        }
        catch (AppException exception) when (exception.StatusCode == StatusCodes.Status409Conflict) {
            logger.LogWarning(exception, "Cluster update cancellation rejected: {Reason}", exception.Message);
            throw new ApplicationServiceException(HttpStatusCode.Conflict, exception.Message, exception);
        }
    }

    private async Task<ClusterUpdateResponse?> AddNodeMetadataAsync(ClusterUpdateResponse? status,
        CancellationToken cancellationToken) {
        if (status is null || status.Nodes.Count == 0) return status;
        try {
            var topology = await documentStore.Maintenance.Server.SendAsync(
                new GetClusterTopologyOperation(), cancellationToken);
            using var session = documentStore.OpenAsyncSession();
            var nodes = await session.Query<EntityClusterNode>().ToListAsync(cancellationToken);
            var runtimeIds = nodes.Select(node => NodeStatusReporter.GetStateId(node.NodeId));
            var runtimeStates = await session.LoadAsync<EntityNodeRuntimeState>(runtimeIds, cancellationToken);
            foreach (var node in status.Nodes) {
                if (!topology.Topology.Members.TryGetValue(node.NodeTag, out var url) ||
                    !Uri.TryCreate(url, UriKind.Absolute, out var address))
                    continue;
                var configured = nodes.FirstOrDefault(candidate =>
                    string.Equals(candidate.AwgMeshIp, address.Host, StringComparison.OrdinalIgnoreCase));
                node.NodeName = configured?.Name;
                node.NodeAddress = configured?.Domain?.ToString() ?? address.Host;
                if (configured is not null && runtimeStates.TryGetValue(
                        NodeStatusReporter.GetStateId(configured.NodeId), out var runtime))
                    node.CurrentImageDigest = runtime?.Metadata.ContainerImageDigest;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
            throw;
        }
        catch (Exception exception) {
            logger.LogWarning(exception, "Could not load node display metadata for update {UpdateId}", status.Id);
        }

        return status;
    }
}