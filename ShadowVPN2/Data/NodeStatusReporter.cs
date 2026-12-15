using System.Collections.Concurrent;
using Microsoft.Extensions.Options;
using Raven.Client.Documents;
using ShadowVPN2.Contracts.Networking;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Cluster;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Entities;
using ShadowVPN2.Infrastructure.Configurations;
using ShadowVPN2.Infrastructure.Containers.Registry.Models;

namespace ShadowVPN2.Data;

public sealed class NodeStatusReporter(
    IDocumentStore documentStore,
    IOptions<LocalConfiguration> localConfiguration,
    IEnumerable<INodeStatusCheck> checks,
    UpdaterClient updaterClient,
    NodeDomainDnsCheck domainDnsCheck,
    IServiceProvider? services,
    ILogger<NodeStatusReporter> logger) : BackgroundService {
    private static readonly TimeSpan PublishInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan CheckTimeout = TimeSpan.FromSeconds(10);
    private readonly string _instanceId = Guid.NewGuid().ToString("N");
    private readonly SemaphoreSlim _publishRequested = new(0, 1);
    private readonly ConcurrentDictionary<string, NodeCheckResult> _results = new(StringComparer.Ordinal);
    private readonly DateTimeOffset _startedAt = DateTimeOffset.UtcNow;
    private volatile DnsCheckOutcome _dnsOutcome = new(null, null);
    private NodeRuntimeMetadata _metadata = new();

    public static string GetStateId(Guid nodeId) {
        return $"NodeRuntimeStates/{nodeId:D}";
    }

    public Task NotifyWarpStateChangedAsync(CancellationToken cancellationToken = default) {
        cancellationToken.ThrowIfCancellationRequested();
        if (_publishRequested.CurrentCount == 0)
            _publishRequested.Release();
        return Task.CompletedTask;
    }

    public async Task<IReadOnlyDictionary<Guid, EntityNodeRuntimeState>> GetStatesAsync(
        IEnumerable<Guid> nodeIds, CancellationToken cancellationToken = default) {
        var ids = nodeIds.Distinct().ToDictionary(GetStateId, nodeId => nodeId);
        if (ids.Count == 0)
            return new Dictionary<Guid, EntityNodeRuntimeState>();
        using var session = documentStore.OpenAsyncSession();
        var states = await session.LoadAsync<EntityNodeRuntimeState>(ids.Keys, cancellationToken);
        return states.Where(pair => pair.Value != null)
            .ToDictionary(pair => ids[pair.Key], pair => pair.Value!);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        await LoadMetadataAsync(stoppingToken);
        var registered = checks.ToDictionary(check => check.Id, StringComparer.Ordinal);
        var workers = registered.Values
            .Select(check => Task.Run(() => RunCheckAsync(check, stoppingToken), stoppingToken))
            .Append(Task.Run(() => RunDnsCheckAsync(stoppingToken), stoppingToken)).ToArray();
        try {
            while (!stoppingToken.IsCancellationRequested) {
                await PublishAsync(stoppingToken);
                await _publishRequested.WaitAsync(PublishInterval, stoppingToken);
            }
        }
        finally {
            await Task.WhenAll(workers);
        }
    }

    private async Task RunCheckAsync(INodeStatusCheck check, CancellationToken stoppingToken) {
        using var timer = new PeriodicTimer(PublishInterval);
        do {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            timeout.CancelAfter(CheckTimeout);
            NodeCheckResult result;
            try {
                result = await check.CheckAsync(timeout.Token);
                if (timeout.IsCancellationRequested)
                    throw new OperationCanceledException(timeout.Token);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) {
                return;
            }
            catch (Exception exception) {
                logger.LogWarning(exception, "Node check {CheckId} failed", check.Id);
                var now = DateTimeOffset.UtcNow;
                result = new NodeCheckResult {
                    Status = NodeCheckStatus.Unknown,
                    CheckedAt = now,
                    ValidUntil = now.Add(PublishInterval),
                    Message = exception is OperationCanceledException ? "Check timed out" : "Check failed"
                };
            }

            _results[check.Id] = result;
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    private async Task RunDnsCheckAsync(CancellationToken stoppingToken) {
        using var timer = new PeriodicTimer(PublishInterval);
        do {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            timeout.CancelAfter(CheckTimeout);
            try {
                var snapshot = await domainDnsCheck.CheckAsync(timeout.Token);
                timeout.Token.ThrowIfCancellationRequested();
                _dnsOutcome = new DnsCheckOutcome(snapshot, null);
                if (snapshot?.State == DomainValidationState.LookupFailed)
                    logger.LogWarning("Node DNS lookup failed: {Error}", snapshot.Error);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) {
                return;
            }
            catch (Exception exception) {
                logger.LogWarning(exception, "Node DNS check failed");
                var now = DateTimeOffset.UtcNow;
                _dnsOutcome = new DnsCheckOutcome(null, new NodeCheckResult {
                    Status = NodeCheckStatus.Unknown,
                    CheckedAt = now,
                    ValidUntil = now.Add(PublishInterval),
                    Message = exception is OperationCanceledException ? "DNS check timed out" : "DNS check failed"
                });
            }

            if (_publishRequested.CurrentCount == 0)
                _publishRequested.Release();
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    private async Task LoadMetadataAsync(CancellationToken stoppingToken) {
        try {
            var image = await updaterClient.GetImageInfoAsync(stoppingToken);
            var actual = ImageReference.Parse(image.ImageRepository ?? "");
            string? digest = null;
            foreach (var reference in image.RepoDigests) {
                var separator = reference.LastIndexOf('@');
                if (separator < 0 || !ImageDigest.IsValid(reference[(separator + 1)..]))
                    continue;
                var repository = ImageReference.Parse(reference[..separator]);
                if (repository.Registry != actual.Registry || repository.Repository != actual.Repository)
                    continue;
                digest = reference[(separator + 1)..];
                break;
            }

            _metadata = _metadata with { ContainerImageDigest = digest };
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) {
            throw;
        }
        catch (Exception exception) {
            logger.LogWarning(exception, "Failed to inspect node container image");
        }
    }

    private async Task PublishAsync(CancellationToken cancellationToken) {
        try {
            var nodeId = localConfiguration.Value.NodeId;
            var dns = _dnsOutcome;
            var results = new Dictionary<string, NodeCheckResult>(_results.ToArray());
            if (dns.Snapshot is { } snapshot) {
                results[NodeDomainDnsCheck.CheckId] = new NodeCheckResult {
                    Status = snapshot.MatchesNode switch {
                        true => NodeCheckStatus.Healthy,
                        false => NodeCheckStatus.Unhealthy,
                        null => NodeCheckStatus.Unknown
                    },
                    CheckedAt = snapshot.CheckedAt,
                    ValidUntil = snapshot.ValidUntil,
                    Message = snapshot.Error ?? snapshot.State.ToString()
                };
            }
            else if (dns.Failure is { } failure) {
                results[NodeDomainDnsCheck.CheckId] = failure;
            }

            using var session = documentStore.OpenAsyncSession();
            var id = GetStateId(nodeId);
            var previous = await session.LoadAsync<EntityNodeRuntimeState>(id, cancellationToken);
            var warpPool = services?.GetService<NodeWarpPoolService>();
            var warp = warpPool?.IsHydrated == true ? warpPool.State : previous?.Warp;
            if (warp is not null && warpPool?.IsHydrated != true &&
                previous?.Checks.TryGetValue("local-warp", out var previousWarpCheck) == true) {
                results["local-warp"] = previousWarpCheck;
            }

            if (warp is not null && warpPool?.IsHydrated == true) {
                var active = warp.ActivePool.Count;
                var countries = warp.ActivePool.Select(slot => slot.Country)
                    .Where(value => !string.IsNullOrWhiteSpace(value))
                    .Distinct(StringComparer.OrdinalIgnoreCase).Take(2).ToArray();
                results["local-warp"] = new NodeCheckResult {
                    Status = warp.Phase switch {
                        NodeWarpPhase.Ready => NodeCheckStatus.Healthy,
                        NodeWarpPhase.Degraded or NodeWarpPhase.Failed => NodeCheckStatus.Unhealthy,
                        _ => NodeCheckStatus.Unknown
                    },
                    CheckedAt = DateTimeOffset.UtcNow,
                    ValidUntil = DateTimeOffset.UtcNow.Add(PublishInterval),
                    Message = countries.Length == 0
                        ? $"{active} active"
                        : $"{active} active ({string.Join(", ", countries)})"
                };
            }

            var state = previous ?? new EntityNodeRuntimeState {
                Id = id, NodeId = nodeId, InstanceId = _instanceId, StartedAt = _startedAt
            };
            state.InstanceId = _instanceId;
            state.StartedAt = _startedAt;
            state.HeartbeatAt = DateTimeOffset.UtcNow;
            state.Metadata = _metadata;
            state.Checks = results;
            state.DomainDns = dns.Snapshot;
            state.Warp = warp;
            if (previous is null)
                await session.StoreAsync(state, state.Id, cancellationToken);
            await session.SaveChangesAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
        }
        catch (Exception exception) {
            logger.LogWarning(exception, "Failed to publish node runtime state");
        }
    }

    private sealed record DnsCheckOutcome(DomainCheckResponse? Snapshot, NodeCheckResult? Failure);
}