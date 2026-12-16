using AwesomeAssertions;
using Raven.Client.Documents;
using Raven.Client.Documents.Changes;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Raven.Client.Http;
using ShadowVPN2.Contracts.Infrastructure.Extensions;
using ShadowVPN2.Contracts.Networking;
using ShadowVPN2.Data;
using ShadowVPN2.Data.Cluster;
using ShadowVPN2.Data.Migrations;
using ShadowVPN2.Entities;
using ShadowVPN2.Exceptions;
using Xunit;
using ClusterUpdateNodeStatus = ShadowVPN2.Contracts.Networking.ClusterUpdateNodeStatus;

namespace ShadowVPN2.Tests;

public sealed class ClusterUpdateStorageTests(RavenServerFixture server) : IClassFixture<RavenServerFixture> {
    private const string Digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string OtherDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private const string HistoryPrefix = "ShadowVPN2/ClusterUpdate/History/";

    [RavenServerFact]
    public async Task Migration_preserves_every_state_field_removes_legacy_key_and_keeps_history() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await server.CreateStoreAsync(timeout.Token);
        var legacy = CreateState();
        var history = new ApplicationUpdateHistoryResponse {
            Id = Guid.NewGuid(), ImageDigest = OtherDigest, Status = ClusterUpdateStatus.Completed,
            StartedAt = legacy.StartedAt.AddDays(-2), CompletedAt = legacy.StartedAt.AddDays(-1)
        };
        var seeded = await store.Operations.SendAsync(new PutCompareExchangeValueOperation<ClusterUpdateState>(
            ClusterUpdateDocument.DocumentId, legacy, 0), token: timeout.Token);
        Assert.True(seeded.Successful);
        var historyResult = await store.Operations.SendAsync(
            new PutCompareExchangeValueOperation<ApplicationUpdateHistoryResponse>(
                HistoryPrefix + history.Id, history, 0), token: timeout.Token);
        Assert.True(historyResult.Successful);

        await MigrateAsync(store, timeout.Token);

        var migrated = await LoadStateAsync(store, timeout.Token);
        migrated.Should().BeEquivalentTo(legacy);
        Assert.Equal(legacy.Id, await new ClusterUpdateService(store).GetAsync(timeout.Token)
            .Then(state => state!.Id));
        Assert.Null(await store.Operations.SendAsync(new GetCompareExchangeValueOperation<ClusterUpdateState>(
            ClusterUpdateDocument.DocumentId), token: timeout.Token));
        var retainedHistory = await store.Operations.SendAsync(
            new GetCompareExchangeValueOperation<ApplicationUpdateHistoryResponse>(HistoryPrefix + history.Id),
            token: timeout.Token);
        Assert.NotNull(retainedHistory);
        Assert.Equal(historyResult.Index, retainedHistory.Index);
        retainedHistory.Value.Should().BeEquivalentTo(history);
        var loadedHistory = await new ClusterUpdateService(store).GetHistoryAsync(timeout.Token);
        loadedHistory.Should().ContainSingle().Which.Should().BeEquivalentTo(history);

        await MigrateAsync(store, timeout.Token);
        var migratedState = await LoadStateAsync(store, timeout.Token);
        migratedState.Should().BeEquivalentTo(legacy);
    }

    [RavenServerFact]
    public async Task Migration_rejects_conflicting_document_without_losing_either_update() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await server.CreateStoreAsync(timeout.Token);
        var legacy = CreateState();
        var existing = CreateState();
        await StoreStateAsync(store, existing, timeout.Token);
        var seeded = await store.Operations.SendAsync(new PutCompareExchangeValueOperation<ClusterUpdateState>(
            ClusterUpdateDocument.DocumentId, legacy, 0), token: timeout.Token);
        Assert.True(seeded.Successful);

        using (var session =
               store.OpenAsyncSession(new SessionOptions { TransactionMode = TransactionMode.ClusterWide })) {
            var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                new ClusterUpdateDocumentMigration().ApplyAsync(session, timeout.Token));
            Assert.Contains("both", exception.Message);
        }

        var loadedState = await LoadStateAsync(store, timeout.Token);
        loadedState.Should().BeEquivalentTo(existing);
        var retained = await store.Operations.SendAsync(new GetCompareExchangeValueOperation<ClusterUpdateState>(
            ClusterUpdateDocument.DocumentId), token: timeout.Token);
        Assert.NotNull(retained);
        Assert.Equal(seeded.Index, retained.Index);
        retained.Value.Should().BeEquivalentTo(legacy);
    }

    [RavenServerFact]
    public async Task Concurrent_starts_have_one_winner_for_new_and_completed_updates() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        foreach (var replacePrevious in new[] { false, true }) {
            using var store = await server.CreateStoreAsync(timeout.Token);
            ClusterUpdateState? previous = null;
            if (replacePrevious) {
                previous = CreateState();
                previous.Status = ClusterUpdateStatus.Completed;
                previous.CurrentNodeIndex = previous.Nodes.Count;
                foreach (var node in previous.Nodes)
                    node.Status = Data.Cluster.ClusterUpdateNodeStatus.Completed;
                await StoreStateAsync(store, previous, timeout.Token);
            }

            var service = new ClusterUpdateService(store);
            var topology = await store.Maintenance.Server.SendAsync(new GetClusterTopologyOperation(), timeout.Token);
            using var writes = new Barrier(2);
            var writeCount = 0;
            store.OnBeforeStore += (_, _) => {
                if (Interlocked.Increment(ref writeCount) <= 2 &&
                    !writes.SignalAndWait(TimeSpan.FromSeconds(20), timeout.Token))
                    throw new TimeoutException("Both starts must load the same state before either writes");
            };
            var starts = await Task.WhenAll(StartAsync(Digest), StartAsync(OtherDigest));
            var winner = Assert.Single(starts, result => result.Update is not null).Update!;
            var rejected = Assert.Single(starts, result => result.Error is not null).Error!;
            Assert.Equal(409, rejected.StatusCode);
            var current = await service.GetAsync(timeout.Token);
            Assert.NotNull(current);
            Assert.Equal(winner.Id, current.Id);
            Assert.Equal(winner.ImageDigest, current.ImageDigest);
            Assert.Equal(ClusterUpdateStatus.Preparing, current.Status);
            Assert.Equal(2, writeCount);
            Assert.Null(await store.Operations.SendAsync(new GetCompareExchangeValueOperation<ClusterUpdateState>(
                ClusterUpdateDocument.DocumentId), token: timeout.Token));
            var history = await service.GetHistoryAsync(timeout.Token);
            if (previous is null) {
                Assert.Empty(history);
            }
            else {
                var archived = Assert.Single(history);
                Assert.Equal(previous.Id, archived.Id);
                Assert.Equal(previous.ImageDigest, archived.ImageDigest);
                Assert.Equal(ClusterUpdateStatus.Completed, archived.Status);
            }

            Task<(ClusterUpdateResponse? Update, AppException? Error)> StartAsync(string digest) {
                return Task.Run(
                    async () => {
                        try {
                            return (await service.StartAsync(new StartClusterUpdateRequest {
                                BackwardCompatible = true, ImageDigest = digest
                            }, topology, topology.NodeTag, timeout.Token), (AppException?)null);
                        }
                        catch (AppException exception) {
                            return (null!, exception);
                        }
                    }, timeout.Token)!;
            }
        }
    }

    [RavenServerFact]
    public async Task Claim_uses_restart_quorum_of_non_skipped_nodes() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await server.CreateStoreAsync(timeout.Token);
        var topology = await store.Maintenance.Server.SendAsync(new GetClusterTopologyOperation(), timeout.Token);
        var localTag = topology.NodeTag;
        topology.Topology.Members["B"] = "http://offline-b";
        topology.Topology.Members["C"] = "http://offline-c";
        var state = new ClusterUpdateState {
            Id = Guid.NewGuid(), ImageDigest = Digest, CurrentNodeIndex = 0,
            Status = ClusterUpdateStatus.Running,
            StartedAt = DateTimeOffset.UtcNow, UpdatedAt = DateTimeOffset.UtcNow,
            Nodes = [
                new ClusterUpdateNodeState
                    { NodeTag = localTag, Status = Data.Cluster.ClusterUpdateNodeStatus.Prepared },
                new ClusterUpdateNodeState { NodeTag = "B", Status = Data.Cluster.ClusterUpdateNodeStatus.Skipped },
                new ClusterUpdateNodeState { NodeTag = "C", Status = Data.Cluster.ClusterUpdateNodeStatus.Skipped }
            ]
        };
        await StoreStateAsync(store, state, timeout.Token);

        var claimed = await new ClusterUpdateService(store).ClaimLocalAsync(localTag, topology, timeout.Token);

        Assert.NotNull(claimed);
        Assert.Equal(ClusterUpdateNodeStatus.Claimed, claimed.Nodes[0].Status);
    }

    [RavenServerFact]
    public async Task Concurrent_node_preparations_retry_without_losing_either_transition() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await server.CreateStoreAsync(timeout.Token);
        var state = CreateState();
        state.Status = ClusterUpdateStatus.Preparing;
        state.CurrentNodeIndex = 0;
        foreach (var node in state.Nodes) {
            node.Status = Data.Cluster.ClusterUpdateNodeStatus.Preparing;
            node.Error = null;
        }

        await StoreStateAsync(store, state, timeout.Token);
        using var writes = new Barrier(2);
        var writeCount = 0;
        store.OnBeforeStore += (_, _) => {
            if (Interlocked.Increment(ref writeCount) <= 2 &&
                !writes.SignalAndWait(TimeSpan.FromSeconds(20), timeout.Token))
                throw new TimeoutException("Both preparations must load the same state before either writes");
        };
        var service = new ClusterUpdateService(store);

        var prepared = await Task.WhenAll(state.Nodes.Select(node => Task.Run(() =>
            service.PrepareLocalAsync(node.NodeTag, state.Id, true, null, timeout.Token), timeout.Token)));

        Assert.All(prepared, result => Assert.NotNull(result));
        Assert.True(writeCount >= 3, "One conflicting write must retry its transition");
        var response = await service.GetAsync(timeout.Token);
        Assert.NotNull(response);
        Assert.Equal(state.Id, response.Id);
        Assert.Equal(ClusterUpdateStatus.Running, response.Status);
        Assert.All(response.Nodes, node => Assert.Equal(ClusterUpdateNodeStatus.Prepared, node.Status));
        var persisted = await LoadStateAsync(store, timeout.Token);
        Assert.All(persisted.Nodes, node => Assert.Equal(Data.Cluster.ClusterUpdateNodeStatus.Prepared, node.Status));
        Assert.Equal(state.StartedAt, persisted.StartedAt);
    }

    [RavenServerFact]
    public async Task Concurrent_reconciliation_failures_accumulate_instead_of_overwriting_each_other() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await server.CreateStoreAsync(timeout.Token);
        var state = CreateState();
        state.Status = ClusterUpdateStatus.Running;
        state.CurrentNodeIndex = 1;
        state.Nodes[0].Status = Data.Cluster.ClusterUpdateNodeStatus.Completed;
        state.Nodes[1].Status = Data.Cluster.ClusterUpdateNodeStatus.Claimed;
        state.Nodes[1].ReconciliationFailures = 0;
        await StoreStateAsync(store, state, timeout.Token);
        using var writes = new Barrier(2);
        var writeCount = 0;
        store.OnBeforeStore += (_, _) => {
            if (Interlocked.Increment(ref writeCount) <= 2 &&
                !writes.SignalAndWait(TimeSpan.FromSeconds(20), timeout.Token))
                throw new TimeoutException("Both failures must load the same state before either writes");
        };
        var service = new ClusterUpdateService(store);

        await Task.WhenAll(Enumerable.Range(0, 2).Select(_ => Task.Run(() =>
                service.RecordReconciliationFailureAsync(state.Id, "B", "Updater unavailable", 2, timeout.Token),
            timeout.Token)));

        Assert.True(writeCount >= 3, "One conflicting write must retry its increment");
        var response = await service.GetAsync(timeout.Token);
        Assert.NotNull(response);
        Assert.Equal(ClusterUpdateStatus.Failed, response.Status);
        Assert.Contains("2 attempts", response.Error);
        Assert.Equal(ClusterUpdateNodeStatus.Completed, response.Nodes[0].Status);
        Assert.Equal(ClusterUpdateNodeStatus.Failed, response.Nodes[1].Status);
        Assert.Equal(2, await LoadStateAsync(store, timeout.Token)
            .Then(state => state.Nodes[1].ReconciliationFailures));
    }

    [RavenServerFact]
    public async Task Service_state_writes_publish_changes_for_the_fixed_document_id() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await server.CreateStoreAsync(timeout.Token);
        using var changes = store.Changes();
        var observable = changes.ForDocument(ClusterUpdateDocument.DocumentId);
        var notification = new TaskCompletionSource<DocumentChange>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var subscription = observable.Subscribe(change => {
            if (change.Type == DocumentChangeTypes.Put)
                notification.TrySetResult(change);
        }, exception => notification.TrySetException(exception));
        await changes.EnsureConnectedNow().WaitAsync(timeout.Token);
        await observable.EnsureSubscribedNow().WaitAsync(timeout.Token);
        var service = new ClusterUpdateService(store);
        var topology = await store.Maintenance.Server.SendAsync(new GetClusterTopologyOperation(), timeout.Token);

        var started = await service.StartAsync(new StartClusterUpdateRequest {
            BackwardCompatible = true, ImageDigest = Digest
        }, topology, topology.NodeTag, timeout.Token);

        var change = await notification.Task.WaitAsync(timeout.Token);
        Assert.Equal(ClusterUpdateDocument.DocumentId, change.Id);
        Assert.Equal(started.Id, await service.GetAsync(timeout.Token).Then(state => state!.Id));
        notification = new TaskCompletionSource<DocumentChange>(TaskCreationOptions.RunContinuationsAsynchronously);
        await service.CancelAsync(started.Id, timeout.Token);
        Assert.Equal(ClusterUpdateDocument.DocumentId,
            await notification.Task.WaitAsync(timeout.Token).Then(change => change.Id));
        Assert.Equal(ClusterUpdateStatus.Cancelled, (await service.GetAsync(timeout.Token))!.Status);
    }

    [RavenServerFact]
    public async Task Start_skips_missing_and_expired_heartbeats_and_advances_to_first_online_node() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var store = await server.CreateStoreAsync(timeout.Token);
        var topology = await store.Maintenance.Server.SendAsync(new GetClusterTopologyOperation(), timeout.Token);
        // The real server persists the operation; the supplied leader view has a voting quorum.
        topology.Topology.Members.Clear();
        var tags = new[] { "NAA", "NAB", "NAC", "NAD" };
        foreach (var tag in tags)
            topology.Topology.Members[tag] = store.Urls[0];
        topology.NodeTag = topology.Leader = "NAD";
        foreach (var tag in tags.Take(3))
            topology.Status[tag] = new NodeStatus { Connected = true };
        var now = DateTimeOffset.UtcNow;
        using (var session = store.OpenAsyncSession()) {
            for (var number = 0; number < tags.Length; number++) {
                var nodeId = Guid.NewGuid();
                await session.StoreAsync(new EntityClusterNode {
                    Id = $"EntityClusterNodes/{number}", NodeId = nodeId, Name = tags[number]
                }, timeout.Token);
                if (number is 0 or 2) {
                    await session.StoreAsync(new EntityNodeRuntimeState {
                        Id = NodeStatusReporter.GetStateId(nodeId),
                        NodeId = nodeId, InstanceId = "test-instance",
                        HeartbeatAt = number == 0 ? now.AddMinutes(-5) : now
                    }, timeout.Token);
                }
            }

            await session.SaveChangesAsync(timeout.Token);
        }

        var service = new ClusterUpdateService(store);
        var started = await service.StartAsync(new StartClusterUpdateRequest {
            BackwardCompatible = true, ImageDigest = Digest
        }, topology, "NAD", timeout.Token);

        Assert.Equal(ClusterUpdateNodeStatus.Skipped, started.Nodes.Single(node => node.NodeTag == "NAA").Status);
        Assert.Equal(ClusterUpdateNodeStatus.Skipped, started.Nodes.Single(node => node.NodeTag == "NAB").Status);
        Assert.Equal(ClusterUpdateNodeStatus.Preparing, started.Nodes.Single(node => node.NodeTag == "NAC").Status);
        Assert.Equal(ClusterUpdateNodeStatus.Preparing, started.Nodes.Single(node => node.NodeTag == "NAD").Status);
        Assert.Equal("NAC", started.CurrentNodeTag);
        var persisted = await service.GetAsync(timeout.Token);
        Assert.Equal(Digest, persisted!.DesiredImageDigest);
        Assert.Equal(started.Nodes.Select(node => node.Status), persisted.Nodes.Select(node => node.Status));
        Assert.Equal("NAC", persisted.CurrentNodeTag);
    }

    private static async Task MigrateAsync(IDocumentStore store, CancellationToken cancellationToken) {
        using var session = store.OpenAsyncSession(new SessionOptions
            { TransactionMode = TransactionMode.ClusterWide });
        await new ClusterUpdateDocumentMigration().ApplyAsync(session, cancellationToken);
        await session.SaveChangesAsync(cancellationToken);
    }

    private static async Task StoreStateAsync(IDocumentStore store, ClusterUpdateState state,
        CancellationToken cancellationToken) {
        using var session = store.OpenAsyncSession(new SessionOptions
            { TransactionMode = TransactionMode.ClusterWide });
        await session.StoreAsync(new ClusterUpdateDocument { State = state }, ClusterUpdateDocument.DocumentId,
            cancellationToken);
        await session.SaveChangesAsync(cancellationToken);
    }

    private static async Task<ClusterUpdateState> LoadStateAsync(IDocumentStore store,
        CancellationToken cancellationToken) {
        using var session = store.OpenAsyncSession();
        var document =
            await session.LoadAsync<ClusterUpdateDocument>(ClusterUpdateDocument.DocumentId, cancellationToken);
        Assert.NotNull(document);
        return document.State;
    }

    private static ClusterUpdateState CreateState() {
        var started = new DateTimeOffset(2026, 9, 4, 10, 11, 12, TimeSpan.FromHours(2));
        return new ClusterUpdateState {
            Id = Guid.NewGuid(), ImageDigest = Digest, CurrentNodeIndex = 1,
            Status = ClusterUpdateStatus.Running, Error = "Retained rollout detail",
            StartedAt = started, UpdatedAt = started.AddMinutes(9),
            Nodes = [
                new ClusterUpdateNodeState {
                    NodeTag = "A", Status = Data.Cluster.ClusterUpdateNodeStatus.Completed, ReconciliationFailures = 1,
                    ClaimedAt = started.AddMinutes(1), CompletedAt = started.AddMinutes(4),
                    Error = "Retained node detail"
                },
                new ClusterUpdateNodeState {
                    NodeTag = "B", Status = Data.Cluster.ClusterUpdateNodeStatus.Claimed, ReconciliationFailures = 2,
                    ClaimedAt = started.AddMinutes(5), CompletedAt = null, Error = "Retained retry detail"
                }
            ]
        };
    }
}