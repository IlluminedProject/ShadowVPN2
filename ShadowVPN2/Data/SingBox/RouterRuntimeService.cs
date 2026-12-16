using System.Collections.Concurrent;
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
    private readonly ConcurrentDictionary<string, RouterSelector> health = new();
    private readonly ConcurrentDictionary<string, string> selected = new();
    private readonly SemaphoreSlim selectorGate = new(1, 1);
    private readonly object stateLock = new();
    private RouterCompilation? compilation;
    private RouterConfiguration? configuration;
    private string? configurationSnapshot;
    private long generation;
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
            configuration = null;
            configurationSnapshot = null;
            updatedAt = null;
            health.Clear();
            selected.Clear();
            state = new RouterRuntimeState { NodeId = localConfiguration.Value.NodeId };
        }
    }

    public void SetConfiguration(RouterCompilation nextCompilation, RouterConfiguration nextConfiguration,
        string topologyJson) {
        lock (stateLock) {
            var snapshot = JsonSerializer.Serialize(nextConfiguration) + topologyJson;
            if (configurationSnapshot == snapshot) return;
            compilation = nextCompilation;
            configuration = nextConfiguration;
            configurationSnapshot = snapshot;
            generation++;
            health.Clear();
            selected.Clear();
            state = new RouterRuntimeState { NodeId = localConfiguration.Value.NodeId };
        }
    }

    internal async Task RestoreSelectionsAsync(RouterCompilation nextCompilation, RouterConfiguration nextConfiguration,
        string topologyJson, CancellationToken ct) {
        await selectorGate.WaitAsync(ct);
        try {
            SetConfiguration(nextCompilation, nextConfiguration, topologyJson);
            foreach (var selector in nextCompilation.Selectors) {
                var outbound = selected.GetValueOrDefault(selector.Tag) ??
                               selector.Default ?? RouterRouteCompiler.BlockTag;
                await client.SelectAsync(selector.Tag, outbound, ct);
            }
        }
        finally { selectorGate.Release(); }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        while (!stoppingToken.IsCancellationRequested) {
            try {
                var interval = await ProbeGenerationAsync(client.ProbeAsync, stoppingToken);
                await PublishStateAsync(stoppingToken);
                await Task.Delay(TimeSpan.FromSeconds(interval), stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception exception) {
                logger.LogError(exception, "Router runtime probe cycle failed");
                await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
            }
        }
    }

    internal async Task<int> ProbeGenerationAsync(Func<string, string, int, CancellationToken, Task<int>> probeAsync,
        CancellationToken ct) {
        RouterCompilation? compiled;
        RouterConfiguration? config;
        long snapshot;
        lock (stateLock) {
            compiled = compilation;
            config = configuration;
            snapshot = generation;
        }

        if (compiled == null || config == null) {
            lock (stateLock) updatedAt = DateTimeOffset.UtcNow;
            return 5;
        }

        var probes = BuildProbePlan(compiled, config, health);
        foreach (var (key, monitor) in probes) {
            ct.ThrowIfCancellationRequested();
            await ProbeAsync(() => probeAsync(key.Tag, key.Url, key.Timeout, ct), monitor, ct);
            lock (stateLock) {
                if (snapshot != generation)
                    return 1;
            }
        }

        var exitStatus = new Dictionary<Guid, RouterExitStatus>();
        foreach (var selector in compiled.SelectorDefinitions.Values) {
            foreach (var exitId in selector.CandidateExitIds) {
                var tag = compiled.ExitOutboundTags[exitId];
                if (tag == RouterRouteCompiler.LocalTag || exitStatus.ContainsKey(exitId)) continue;
                var relevantProbes = probes.Where(probe => probe.Key.Tag == tag).ToArray();
                if (relevantProbes.Length == 0) {
                    exitStatus[exitId] = new RouterExitStatus {
                        ExitId = exitId, Available = false, DelayMilliseconds = null
                    };
                    continue;
                }

                var availableMonitor = relevantProbes.Select(probe => probe.Value)
                    .FirstOrDefault(monitor => monitor.IsHealthy);
                var monitor = availableMonitor ?? relevantProbes.Select(probe => probe.Value).First();
                exitStatus[exitId] = new RouterExitStatus {
                    ExitId = exitId, Available = monitor.IsHealthy, DelayMilliseconds = monitor.DelayMilliseconds
                };
            }
        }

        var routeStatus = new List<RouterRouteStatus>();

        foreach (var selector in compiled.SelectorDefinitions.Values) {
            var candidates = new List<(string Tag, int Delay)>();
            foreach (var tag in selector.CandidateTags.Distinct()) {
                if (tag == RouterRouteCompiler.LocalTag) {
                    candidates.Add((tag, 0));
                    continue;
                }

                var group = selector.Group;
                var probe = (Url: group?.ProbeUrl ?? config.DefaultProbeUrl,
                    Timeout: group?.ProbeTimeoutMilliseconds ?? 5000, Tag: tag);
                if (probes.TryGetValue(probe, out var monitor) && monitor.IsHealthy &&
                    monitor.DelayMilliseconds is { } delay)
                    candidates.Add((tag, delay));
            }

            selected.TryGetValue(selector.Tag, out var active);
            var tolerance = selector.Group?.SwitchToleranceMilliseconds ?? 50;
            var next = RouterSelector.Choose(candidates, active, tolerance);
            var fallback = false;
            if (next == null) {
                if (selector.FailureAction == RouterFailureAction.Local) next = RouterRouteCompiler.LocalTag;
                else {
                    var fallbackCandidates = new List<(string Tag, int Delay)>();
                    foreach (var tag in selector.FallbackTags.Distinct()) {
                        if (tag == RouterRouteCompiler.LocalTag) {
                            fallbackCandidates.Add((tag, 0));
                            continue;
                        }

                        var group = selector.FallbackGroup;
                        var probeKey = (Url: group?.ProbeUrl ?? config.DefaultProbeUrl,
                            Timeout: group?.ProbeTimeoutMilliseconds ?? 5000, Tag: tag);
                        if (probes.TryGetValue(probeKey, out var monitor) && monitor.IsHealthy &&
                            monitor.DelayMilliseconds is { } delay)
                            fallbackCandidates.Add((tag, delay));
                    }

                    next = RouterSelector.Choose(fallbackCandidates, active,
                        selector.FallbackGroup?.SwitchToleranceMilliseconds ?? 50);
                }

                fallback = next != null;
            }

            if (next == null) {
                next = RouterRouteCompiler.BlockTag;
                fallback = true;
            }

            await selectorGate.WaitAsync(ct);
            try {
                lock (stateLock) {
                    if (snapshot != generation)
                        return 1;
                }

                await client.SelectAsync(selector.Tag, next, ct);
                lock (stateLock) {
                    if (snapshot != generation)
                        return 1;
                    selected[selector.Tag] = next;
                }
            }
            finally { selectorGate.Release(); }

            routeStatus.Add(new RouterRouteStatus {
                RuleId = selector.RuleId, SelectedOutbound = next, FallbackActive = fallback
            });
        }

        lock (stateLock) {
            if (snapshot != generation) return 1;
            state = new RouterRuntimeState {
                NodeId = localConfiguration.Value.NodeId, Exits = exitStatus.Values.ToList(), Routes = routeStatus
            };
            updatedAt = DateTimeOffset.UtcNow;
        }

        return config.Groups.Select(group => group.ProbeIntervalSeconds).DefaultIfEmpty(30).Min();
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

    internal static async Task<int?> ProbeAsync(Func<Task<int>> probe, RouterSelector monitor,
        CancellationToken cancellationToken) {
        try {
            var delay = await probe();
            monitor.ReportSuccess(delay);
            return delay;
        }
        catch (HttpRequestException) { monitor.ReportFailure(); }
        catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested) { monitor.ReportFailure(); }
        catch (JsonException) { monitor.ReportFailure(); }

        return null;
    }

    internal static Dictionary<(string Url, int Timeout, string Tag), RouterSelector> BuildProbePlan(
        RouterCompilation compilation, RouterConfiguration configuration,
        ConcurrentDictionary<string, RouterSelector> health) {
        var probes = new Dictionary<(string Url, int Timeout, string Tag), RouterSelector>();
        foreach (var selector in compilation.SelectorDefinitions.Values) {
            Add(selector.CandidateTags, selector.Group);
            Add(selector.FallbackTags, selector.FallbackGroup);

            void Add(IEnumerable<string> tags, RouterGroup? group) {
                foreach (var tag in tags.Distinct()) {
                    if (tag == RouterRouteCompiler.LocalTag || tag == RouterRouteCompiler.BlockTag) continue;
                    var url = group?.ProbeUrl ?? configuration.DefaultProbeUrl;
                    var timeout = group?.ProbeTimeoutMilliseconds ?? 5000;
                    var key = (url, timeout, tag);
                    var healthKey = $"{url}:{timeout}:{tag}";
                    probes.TryAdd(key, health.GetOrAdd(healthKey,
                        _ => new RouterSelector(group?.SwitchToleranceMilliseconds ?? 50)));
                }
            }
        }

        return probes;
    }
}