using System.Text.Json;
using Microsoft.Extensions.Options;
using Raven.Client.Documents;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Infrastructure.Configurations;

namespace ShadowVPN2.Data.SingBox;

public sealed class RouterRuntimeService(
    IOptions<LocalConfiguration> localConfiguration,
    RouterRuntimeClient client,
    IDocumentStore documentStore,
    ILogger<RouterRuntimeService> logger) : BackgroundService {
    private readonly object stateLock = new();
    private RouterCompilation? compilation;
    private string? configurationSnapshot;
    private long generation;
    private bool publishClearedState;
    private RouterRuntimeState state = new() { NodeId = localConfiguration.Value.NodeId };
    private DateTimeOffset? updatedAt;

    public RouterRuntimeState State {
        get {
            lock (stateLock) return state;
        }
    }

    public static string GetStateId(Guid nodeId) {
        return $"RouterRuntimeStates/{nodeId:D}";
    }

    public async Task<RouterNodeStatus?> GetStatusAsync(Guid nodeId,
        CancellationToken cancellationToken = default) {
        var local = State;
        if (local.NodeId == nodeId) {
            DateTimeOffset? timestamp;
            lock (stateLock) timestamp = updatedAt;
            return new RouterNodeStatus {
                NodeId = local.NodeId, Exits = local.Exits, Routes = local.Routes, UpdatedAt = timestamp
            };
        }

        using var session = documentStore.OpenAsyncSession();
        var remote = await session.LoadAsync<EntityRouterRuntimeState>(GetStateId(nodeId), cancellationToken);
        return remote is null
            ? null
            : new RouterNodeStatus {
                NodeId = remote.NodeId, Exits = remote.Exits, Routes = remote.Routes, UpdatedAt = remote.UpdatedAt
            };
    }

    public void Disable() {
        lock (stateLock) {
            generation++;
            compilation = null;
            configurationSnapshot = null;
            updatedAt = null;
            state = new RouterRuntimeState { NodeId = localConfiguration.Value.NodeId };
            publishClearedState = true;
        }
    }

    public void SetConfiguration(RouterCompilation nextCompilation, RouterConfiguration nextConfiguration,
        string topologyJson) {
        lock (stateLock) {
            var snapshot = JsonSerializer.Serialize(nextConfiguration) + JsonSerializer.Serialize(nextCompilation) +
                           topologyJson;
            if (configurationSnapshot == snapshot) return;
            compilation = nextCompilation;
            configurationSnapshot = snapshot;
            generation++;
            updatedAt = null;
            state = new RouterRuntimeState { NodeId = localConfiguration.Value.NodeId };
        }
    }

    public Task SetConfigurationAsync(RouterCompilation nextCompilation, RouterConfiguration nextConfiguration,
        string topologyJson, CancellationToken ct) {
        SetConfiguration(nextCompilation, nextConfiguration, topologyJson);
        return RefreshStateAsync(ct);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        while (!stoppingToken.IsCancellationRequested) {
            try {
                await RefreshStateAsync(stoppingToken);
                if (ShouldPublishState()) {
                    await PublishStateAsync(stoppingToken);
                    MarkClearedStatePublished();
                }

                await timer.WaitForNextTickAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception exception) {
                logger.LogError(exception, "Router runtime snapshot cycle failed");
                lock (stateLock) updatedAt = null;
                try {
                    await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            }
        }
    }

    private bool ShouldPublishState() {
        lock (stateLock) return compilation != null || publishClearedState;
    }

    private void MarkClearedStatePublished() {
        lock (stateLock) {
            if (compilation is null) publishClearedState = false;
        }
    }

    private async Task RefreshStateAsync(CancellationToken ct) {
        RouterCompilation? compiled;
        long snapshot;
        lock (stateLock) {
            compiled = compilation;
            snapshot = generation;
        }

        if (compiled == null) {
            lock (stateLock) updatedAt = null;
            return;
        }

        var failovers = await client.GetFailoversAsync(ct);
        var exitStatus = new Dictionary<Guid, RouterExitStatus>();
        var targetsByTag = compiled.Targets.GroupBy(target => target.OutboundTag, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.ToArray(), StringComparer.Ordinal);
        var routeStatus = new List<RouterRouteStatus>(compiled.Targets.Count);
        var routeKeys = new HashSet<(Guid? RuleId, Guid? PolicyId, string OutboundTag)>();
        foreach (var failover in failovers) {
            if (targetsByTag.TryGetValue(failover.Tag, out var targets)) {
                foreach (var target in targets) {
                    if (!routeKeys.Add((target.RuleId, target.PolicyId, target.OutboundTag))) continue;
                    routeStatus.Add(new RouterRouteStatus {
                        RuleId = target.RuleId, PolicyId = target.PolicyId,
                        SelectedOutbound = failover.Selected ?? string.Empty,
                        SelectedOutboundName = compiled.OutboundDisplays.TryGetValue(failover.Selected ?? string.Empty,
                            out var display)
                            ? display.Name
                            : null,
                        ViaNodeName = compiled.OutboundDisplays.TryGetValue(failover.Selected ?? string.Empty,
                            out display)
                            ? display.ViaNodeName
                            : null,
                        FallbackActive = target.FallbackActive || failover.FallbackActive,
                        ActiveTier = failover.ActiveTier,
                        LastSwitchAt = failover.LastSwitchAt,
                        Tiers = failover.Tiers.Select(tier => new RouterFailoverTierStatus {
                            Index = tier.Index,
                            Mode = tier.Mode,
                            Candidates = (tier.Candidates.Count > 0 ? tier.Candidates : tier.Outbounds)
                                .Select(candidate => new RouterFailoverCandidateStatus {
                                    Tag = candidate.Tag,
                                    Name = compiled.OutboundDisplays.TryGetValue(candidate.Tag,
                                        out var candidateDisplay)
                                        ? candidateDisplay.Name
                                        : candidate.Tag,
                                    ViaNodeName =
                                        compiled.OutboundDisplays.TryGetValue(candidate.Tag, out candidateDisplay)
                                            ? candidateDisplay.ViaNodeName
                                            : null,
                                    Status = candidate.Status,
                                    DelayMilliseconds = candidate.DelayMilliseconds,
                                    ConsecutiveFails = candidate.ConsecutiveFails,
                                    ConsecutiveSuccesses = candidate.ConsecutiveSuccesses,
                                    LastCheckAt = candidate.LastCheckAt,
                                    LastError = candidate.LastError
                                }).ToList()
                        }).ToList()
                    });
                }
            }

            foreach (var candidate in failover.Tiers.SelectMany(tier => tier.Candidates.Count > 0
                         ? tier.Candidates
                         : tier.Outbounds)) {
                const string exitPrefix = "router-exit-";
                if (!candidate.Tag.StartsWith(exitPrefix, StringComparison.Ordinal) ||
                    candidate.Tag.Length < exitPrefix.Length + 32 ||
                    !Guid.TryParseExact(candidate.Tag.AsSpan(exitPrefix.Length, 32), "N", out var exitId)) continue;
                var available = candidate.Status.Equals("available", StringComparison.OrdinalIgnoreCase) ||
                                candidate.Status.Equals("healthy", StringComparison.OrdinalIgnoreCase) ||
                                candidate.Status.Equals("up", StringComparison.OrdinalIgnoreCase) ||
                                candidate.Status.Equals("ok", StringComparison.OrdinalIgnoreCase);
                if (!exitStatus.TryGetValue(exitId, out var current) || available ||
                    (candidate.DelayMilliseconds is { } delay &&
                     (current.DelayMilliseconds is null || delay < current.DelayMilliseconds)))
                    exitStatus[exitId] = new RouterExitStatus {
                        ExitId = exitId, Available = available, DelayMilliseconds = candidate.DelayMilliseconds
                    };
            }
        }

        lock (stateLock) {
            if (snapshot != generation) return;
            state = new RouterRuntimeState {
                NodeId = localConfiguration.Value.NodeId, Exits = exitStatus.Values.ToList(), Routes = routeStatus
            };
            updatedAt = DateTimeOffset.UtcNow;
        }
    }

    private async Task PublishStateAsync(CancellationToken cancellationToken) {
        RouterRuntimeState snapshot;
        DateTimeOffset? timestamp;
        lock (stateLock) {
            snapshot = state;
            timestamp = updatedAt;
        }

        using var session = documentStore.OpenAsyncSession();
        var entity = new EntityRouterRuntimeState {
            Id = GetStateId(snapshot.NodeId), NodeId = snapshot.NodeId,
            UpdatedAt = timestamp ?? DateTimeOffset.MinValue,
            Exits = snapshot.Exits, Routes = snapshot.Routes
        };
        await session.StoreAsync(entity, entity.Id, cancellationToken);
        await session.SaveChangesAsync(cancellationToken);
    }
}