using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.Extensions.Options;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Infrastructure.Configurations;

namespace ShadowVPN2.Data.SingBox;

public sealed class RouterRuntimeService(
    IOptions<LocalConfiguration> localConfiguration,
    RouterRuntimeClient client,
    ILogger<RouterRuntimeService> logger) : BackgroundService {
    private readonly ConcurrentDictionary<string, RouterSelector> health = new();
    private readonly ConcurrentDictionary<string, string> selected = new();
    private readonly object stateLock = new();
    private RouterCompilation? compilation;
    private RouterConfiguration? configuration;
    private string? configurationSnapshot;
    private long generation;
    private RouterRuntimeState state = new();

    public RouterRuntimeState State {
        get {
            lock (stateLock) return state;
        }
    }

    public void Disable() {
        lock (stateLock) {
            generation++;
            compilation = null;
            configuration = null;
            configurationSnapshot = null;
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

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        while (!stoppingToken.IsCancellationRequested) {
            try { await Task.Delay(TimeSpan.FromSeconds(await ProbeGenerationAsync(stoppingToken)), stoppingToken); }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception exception) {
                logger.LogError(exception, "Router runtime probe cycle failed");
                await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
            }
        }
    }

    private async Task<int> ProbeGenerationAsync(CancellationToken ct) {
        RouterCompilation? compiled;
        RouterConfiguration? config;
        long snapshot;
        lock (stateLock) {
            compiled = compilation;
            config = configuration;
            snapshot = generation;
        }

        if (compiled == null || config == null) return 5;

        var probes = BuildProbePlan(compiled, config, health);
        var delays = new Dictionary<(string Url, int Timeout, string Tag), int>();
        foreach (var (key, monitor) in probes) {
            ct.ThrowIfCancellationRequested();
            var result = await ProbeAsync(() => client.ProbeAsync(key.Tag, key.Url, key.Timeout, ct), monitor, ct);
            if (result.HasValue) delays[key] = result.Value;
            lock (stateLock) {
                if (snapshot != generation)
                    return 1;
            }
        }

        var exitStatus = new Dictionary<Guid, RouterExitStatus>();
        foreach (var selector in compiled.Selectors.Values) {
            foreach (var exitId in selector.CandidateExitIds) {
                var tag = compiled.ExitOutboundTags[exitId];
                if (tag == RouterRouteCompiler.LocalTag || exitStatus.ContainsKey(exitId)) continue;
                var relevantProbes = probes.Where(probe => probe.Key.Tag == tag).ToArray();
                var availableMonitor = relevantProbes.Select(probe => probe.Value)
                    .FirstOrDefault(monitor => monitor.IsHealthy);
                var monitor = availableMonitor ?? relevantProbes.Select(probe => probe.Value).First();
                exitStatus[exitId] = new RouterExitStatus {
                    ExitId = exitId, Available = monitor.IsHealthy, DelayMilliseconds = monitor.DelayMilliseconds
                };
            }
        }

        var routeStatus = new List<RouterRouteStatus>();

        foreach (var selector in compiled.Selectors.Values) {
            var candidates = new List<(string Tag, int Delay)>();
            foreach (var tag in selector.CandidateTags.Distinct()) {
                if (tag == RouterRouteCompiler.LocalTag) {
                    candidates.Add((tag, 0));
                    continue;
                }

                var groupKey = selector.ExitGroups.GetValueOrDefault(tag);
                var group = config.Groups.FirstOrDefault(item => item.Id.ToString("N") == groupKey) ?? selector.Group;
                var probe = (Url: group?.ProbeUrl ?? config.DefaultProbeUrl,
                    Timeout: group?.ProbeTimeoutMilliseconds ?? 5000, Tag: tag);
                if (probes.TryGetValue(probe, out var monitor) && monitor.IsHealthy &&
                    delays.TryGetValue(probe, out var delay))
                    candidates.Add((tag, delay));
            }

            selected.TryGetValue(selector.Tag, out var active);
            var tolerance = selector.Group?.SwitchToleranceMilliseconds ?? 50;
            var current = active == RouterRouteCompiler.LocalTag
                ? (Tag: active, Delay: 0)
                : active == null
                    ? default
                    : candidates.FirstOrDefault(candidate => candidate.Tag == active);
            var quickest = candidates.OrderBy(candidate => candidate.Delay).FirstOrDefault();
            var next = quickest.Tag;
            if (current.Tag != null && quickest.Tag != null && current.Delay - quickest.Delay < tolerance)
                next = current.Tag;
            var fallback = false;
            if (next == null) {
                if (selector.FailureAction == RouterFailureAction.Local) next = RouterRouteCompiler.LocalTag;
                else {
                    next = selector.FallbackTags.FirstOrDefault(tag => {
                        if (tag == RouterRouteCompiler.LocalTag) return true;
                        var groupKey = selector.ExitGroups.GetValueOrDefault(tag);
                        var group = config.Groups.FirstOrDefault(item => item.Id.ToString("N") == groupKey) ??
                                    selector.Group;
                        var probeKey = (Url: group?.ProbeUrl ?? config.DefaultProbeUrl,
                            Timeout: group?.ProbeTimeoutMilliseconds ?? 5000, Tag: tag);
                        return probes.TryGetValue(probeKey, out var monitor) && monitor.IsHealthy;
                    });
                }

                fallback = next != null;
            }

            if (next == null) {
                next = RouterRouteCompiler.BlockTag;
                fallback = true;
            }

            lock (stateLock) {
                if (snapshot != generation)
                    return 1;
            }

            await client.SelectAsync(selector.Tag, next, ct);
            selected[selector.Tag] = next;
            routeStatus.Add(new RouterRouteStatus {
                RuleId = selector.RuleId, SelectedOutbound = next, FallbackActive = fallback
            });
        }

        lock (stateLock) {
            if (snapshot != generation) return 1;
            state = new RouterRuntimeState {
                NodeId = localConfiguration.Value.NodeId, Exits = exitStatus.Values.ToList(), Routes = routeStatus
            };
        }

        return config.Groups.Select(group => group.ProbeIntervalSeconds).DefaultIfEmpty(30).Min();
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
        foreach (var selector in compilation.Selectors.Values) {
            foreach (var tag in selector.CandidateTags.Concat(selector.FallbackTags).Distinct()) {
                if (tag == RouterRouteCompiler.LocalTag || tag == RouterRouteCompiler.BlockTag) continue;
                var groupKey = selector.ExitGroups.GetValueOrDefault(tag);
                var group = configuration.Groups.FirstOrDefault(item => item.Id.ToString("N") == groupKey) ??
                            selector.Group;
                var url = group?.ProbeUrl ?? configuration.DefaultProbeUrl;
                var timeout = group?.ProbeTimeoutMilliseconds ?? 5000;
                var key = (url, timeout, tag);
                var healthKey = $"{url}:{timeout}:{tag}";
                probes.TryAdd(key, health.GetOrAdd(healthKey,
                    _ => new RouterSelector(group?.SwitchToleranceMilliseconds ?? 50)));
            }
        }

        return probes;
    }
}