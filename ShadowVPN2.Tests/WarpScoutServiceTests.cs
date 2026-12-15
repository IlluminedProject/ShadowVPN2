using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Entities;
using ShadowVPN2.Infrastructure.Configurations;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class WarpScoutServiceTests(RavenServerFixture server) : IClassFixture<RavenServerFixture> {
    [RavenServerFact]
    public async Task Remote_scan_forwards_account_registered_on_target_without_loading_it_locally() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await server.CreateStoreAsync(timeout.Token);
        var localNodeId = Guid.NewGuid();
        var remoteNodeId = Guid.NewGuid();
        using (var session = store.OpenAsyncSession()) {
            await session.StoreAsync(new EntityClusterNode {
                Id = "EntityClusterNodes/1", NodeId = localNodeId, Name = "Local"
            }, timeout.Token);
            await session.StoreAsync(new EntityClusterNode {
                Id = "EntityClusterNodes/2", NodeId = remoteNodeId, Name = "Remote"
            }, timeout.Token);
            await session.SaveChangesAsync(timeout.Token);
        }

        var accountId = Guid.NewGuid();
        var meshClient = new RecordingWarpScoutMeshClient(accountId);
        var localOptions = Options.Create(new LocalConfiguration { NodeId = localNodeId });
        using var nodeService = new NodeService(store, localOptions, null!, null!, null!, null!,
            NullLogger<NodeService>.Instance);
        var service = new WarpScoutService(null!, new WarpAccountService(store), nodeService, meshClient,
            localOptions, NullLogger<WarpScoutService>.Instance);

        var status = await service.StartAsync(
            new WarpScanRequest(remoteNodeId, WarpScanProtocol.WireGuard), timeout.Token);

        Assert.Equal(accountId, meshClient.ForwardedAccountId);
        Assert.Equal(accountId, status.AccountId);
    }

    private sealed class RecordingWarpScoutMeshClient(Guid accountId) : WarpScoutMeshClient(null!, null!,
        Options.Create(new LocalConfiguration()), NullLogger<WarpScoutMeshClient>.Instance) {
        public Guid? ForwardedAccountId { get; private set; }

        public override Task<WarpAccountSummaryResponse> RegisterAsync(Guid nodeId,
            WarpAccountRegistrationRequest request, CancellationToken ct) {
            return Task.FromResult(new WarpAccountSummaryResponse {
                Id = accountId,
                Name = "Remote WARP",
                HasWireGuard = true
            });
        }

        public override Task<WarpScanStatus> StartAsync(Guid nodeId, WarpScanRequest request,
            CancellationToken ct) {
            ForwardedAccountId = request.AccountId;
            return Task.FromResult(new WarpScanStatus(Guid.NewGuid(), nodeId, request.AccountId,
                WarpScanState.Running, "scan", 0, 0, [], null, null, null));
        }
    }
}