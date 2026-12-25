using System.Collections;
using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using FluentValidation;
using Microsoft.Extensions.Options;
using Raven.Client.Documents;
using ShadowVPN2.Contracts.Infrastructure.Extensions;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Exceptions;
using ShadowVPN2.Infrastructure.Configurations;
using ShadowVPN2.WarpScout;

namespace ShadowVPN2.Data.Routing;

public sealed class NodeWarpPoolService(
    IDocumentStore documentStore,
    WarpScoutRunner runner,
    WarpAccountService accounts,
    WarpScoutMeshClient meshClient,
    GlobalConfigurationService globalConfiguration,
    RouterRuntimeService routerRuntime,
    IOptions<LocalConfiguration> localConfiguration,
    IServiceProvider services,
    ILogger<NodeWarpPoolService> logger) : BackgroundService {
    private static readonly TimeSpan ScanInterval = TimeSpan.FromHours(6);
    private static readonly TimeSpan PoolSwapCooldown = TimeSpan.FromMinutes(30);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly ConcurrentDictionary<Guid, byte> _manualScans = new();
    private bool _activated;
    private HashSet<Guid> _exitIds = [];
    private NodeWarpSettings? _nodeSettings;
    private bool _policyChanged;
    private string? _policySignature;
    private Guid? _registrationNodeId;
    private volatile NodeWarpState? _state;
    private LocalWarpExitTarget? _target;

    public bool IsHydrated {
        get => _state is not null;
    }

    public NodeWarpState? State {
        get => _state;
    }

    public async Task<IReadOnlyList<NodeWarpNodeResponse>> GetNodeStatesAsync(CancellationToken ct = default) {
        var nodes = await GetNodesAsync(ct);
        var ids = nodes.Select(node => NodeStatusReporter.GetStateId(node.NodeId)).ToArray();
        using var session = documentStore.OpenAsyncSession();
        var states = await session.LoadAsync<EntityNodeRuntimeState>(ids, ct);
        return nodes.Select(node => new NodeWarpNodeResponse(node.NodeId,
            node.NodeId == localConfiguration.Value.NodeId && IsHydrated
                ? _state
                : states.GetValueOrDefault(NodeStatusReporter.GetStateId(node.NodeId))?.Warp, node.Warp)).ToArray();
    }

    public async Task UpdateNodeSettingsAsync(Guid nodeId, NodeWarpSettings settings, CancellationToken ct = default) {
        ArgumentNullException.ThrowIfNull(settings);
        new NodeWarpSettingsValidator().ValidateAndThrow(settings);
        await _gate.WaitAsync(ct);
        try {
            using var session = documentStore.OpenAsyncSession();
            var node = await session.Query<EntityClusterNode>().FirstOrDefaultAsync(item => item.NodeId == nodeId, ct)
                       ?? throw new AppException(StatusCodes.Status404NotFound, "The cluster node was not found.");
            var router = await globalConfiguration.GetAsync(ct).Then(configuration => configuration.Router);
            var nodes = await GetNodesAsync(ct);
            var target = GetUsedTargets(router, nodeId, EligibleNodeIds(nodes)).FirstOrDefault().Target ??
                         router.Exits.Where(exit => RouterPolicyResolver.IsHostedOn(exit, nodeId))
                             .Select(exit => exit.Target).OfType<LocalWarpExitTarget>().FirstOrDefault();
            var poolSize = settings.PoolSize ?? target?.PoolSize ?? 3;
            var reserveSize = settings.ReserveSize ?? target?.ReserveSize ?? 2;
            if (!IsEffectivePoolSizeValid(poolSize, reserveSize)) {
                throw new AppException(StatusCodes.Status400BadRequest,
                    "Effective WARP pool and reserve size must total at most 16 slots.");
            }

            node.Warp = settings;
            await session.SaveChangesAsync(ct);
            if (nodeId == localConfiguration.Value.NodeId) {
                await RefreshInputsAsync(ct, true);
                if (_nodeSettings?.Disabled == true) await DisablePoolAsync(ct);
                else await ScanAsync(true, true, ct);
            }
            else await meshClient.RescanAsync(nodeId, ct);
        }
        finally { _gate.Release(); }
    }

    public async Task RescanAsync(Guid nodeId, CancellationToken ct = default) {
        if (nodeId != localConfiguration.Value.NodeId) {
            await meshClient.RescanAsync(nodeId, ct);
            return;
        }

        if (!_manualScans.TryAdd(nodeId, 0)) return;
        _ = RunManualRescanAsync(nodeId);
    }

    private async Task RunManualRescanAsync(Guid nodeId) {
        try {
            await _gate.WaitAsync();
            try {
                await HydrateAsync(CancellationToken.None);
                await RefreshInputsAsync(CancellationToken.None, true);
                if (_nodeSettings?.Disabled == true) await DisablePoolAsync(CancellationToken.None);
                else await ScanAsync(true, true, CancellationToken.None);
            }
            finally { _gate.Release(); }
        }
        catch (Exception exception) {
            logger.LogWarning(exception, "LocalWarp manual rescan failed on node {NodeId}", nodeId);
        }
        finally { _manualScans.TryRemove(nodeId, out _); }
    }

    public async Task<WarpAccountSummaryResponse> ImportAccountAsync(Guid nodeId, string name, string json,
        CancellationToken ct = default) {
        if (nodeId != localConfiguration.Value.NodeId)
            return await meshClient.ImportAccountAsync(nodeId, new WarpAccountImportRequest(name, json), ct);
        if (string.IsNullOrWhiteSpace(name))
            throw new AppException(StatusCodes.Status400BadRequest, "A WARP account name is required.");
        if (Encoding.UTF8.GetByteCount(json) > WarpAccountImportRequest.MaxBytes)
            throw new AppException(StatusCodes.Status413PayloadTooLarge, "The WARP account file is too large.");
        WarpAccountSummaryResponse account;
        try {
            account = await accounts.ImportWarpScoutAccountJsonAsync(name, json, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception exception) when (exception is JsonException or ArgumentException or FormatException) {
            throw new AppException(StatusCodes.Status400BadRequest, "The WARP account file is invalid.");
        }

        await _gate.WaitAsync(ct);
        try {
            await HydrateAsync(ct);
            var state = Clone(_state) ?? new NodeWarpState();
            state.AccountIds.Add(account.Id);
            state.AccountIds = state.AccountIds.Distinct().ToList();
            _state = state;
            await NotifyAsync(ct);
        }
        finally { _gate.Release(); }

        return account;
    }

    public async Task<bool> TriggerRemoteRescanAsync(CancellationToken ct = default) {
        await RescanAsync(localConfiguration.Value.NodeId, ct);
        return true;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        globalConfiguration.ConfigurationChanged += OnConfigurationChanged;
        try {
            await HydrateAsync(stoppingToken);
            await RunActivationCycleAsync(stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { throw; }
        catch (Exception exception) { logger.LogWarning(exception, "LocalWarp initial activation failed"); }

        try {
            using var timer = new PeriodicTimer(ScanInterval);
            while (await timer.WaitForNextTickAsync(stoppingToken)) {
                try { await RunActivationCycleAsync(stoppingToken); }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
                catch (Exception exception) { logger.LogWarning(exception, "LocalWarp pool maintenance failed"); }
            }
        }
        finally { globalConfiguration.ConfigurationChanged -= OnConfigurationChanged; }
    }

    private void OnConfigurationChanged(object? sender, EntityGlobalConfiguration configuration) {
        _ = RunConfigurationChangeCycleAsync();
    }

    private async Task RunConfigurationChangeCycleAsync() {
        try { await RunActivationCycleAsync(CancellationToken.None); }
        catch (Exception exception) { logger.LogWarning(exception, "LocalWarp configuration refresh failed"); }
    }

    private async Task HydrateAsync(CancellationToken ct) {
        if (_state is not null) return;
        using var session = documentStore.OpenAsyncSession();
        var runtime = await session.LoadAsync<EntityNodeRuntimeState>(
            NodeStatusReporter.GetStateId(localConfiguration.Value.NodeId), ct);
        _state = Clone(runtime?.Warp) ?? new NodeWarpState();
    }

    private async Task RefreshInputsAsync(CancellationToken ct, bool forceScan = false) {
        var router = await globalConfiguration.GetAsync(ct).Then(configuration => configuration.Router);
        var nodeId = localConfiguration.Value.NodeId;
        var nodes = await GetNodesAsync(ct);
        var node = nodes.FirstOrDefault(item => item.NodeId == nodeId);
        _nodeSettings = node?.Warp;
        var targetAndIds = GetUsedTargets(router, nodeId, EligibleNodeIds(nodes)).FirstOrDefault();
        _target = targetAndIds.Target ??
                  router.Exits.Where(exit => RouterPolicyResolver.IsHostedOn(exit, nodeId))
                      .Select(exit => exit.Target).OfType<LocalWarpExitTarget>().FirstOrDefault();
        _exitIds = targetAndIds.ExitIds ?? [];
        _registrationNodeId = _target?.RegistrationNodeId;
        var signature = JsonSerializer.Serialize(new { Target = _target, Settings = _nodeSettings });
        _policyChanged = _policySignature is not null && _policySignature != signature;
        _policySignature = signature;
        _activated = ShouldActivate(router.Enabled, _target, _nodeSettings?.Disabled == true, forceScan,
            targetAndIds.Target is not null);
    }

    private async Task RunActivationCycleAsync(CancellationToken ct) {
        await _gate.WaitAsync(ct);
        try {
            await HydrateAsync(ct);
            var wasActivated = _activated;
            await RefreshInputsAsync(ct);
            if (_activated) await ScanAsync(false, false, ct);
            else if (wasActivated || _nodeSettings?.Disabled == true || _state?.ActivePool.Count > 0)
                await DisablePoolAsync(ct);
        }
        finally { _gate.Release(); }
    }

    private async Task DisablePoolAsync(CancellationToken ct) {
        var state = Clone(_state) ?? new NodeWarpState();
        var changed = state.ActivePool.Count > 0 || state.Phase != NodeWarpPhase.Idle;
        state.ActivePool.Clear();
        state.Phase = NodeWarpPhase.Idle;
        _state = state;
        if (!changed) return;
        await NotifyAsync(ct);
        await services.GetRequiredService<SingBoxService>().RegenerateAndApplyConfigAsync(ct);
    }

    private async Task ScanAsync(bool manual, bool policyChanged, CancellationToken ct) {
        if (!_activated || _target is null) return;
        var state = Clone(_state) ?? new NodeWarpState();
        state.Phase = NodeWarpPhase.Registering;
        _state = state;
        await NotifyAsync(ct);
        var target = _target;
        var settings = _nodeSettings;
        var poolSize = settings?.PoolSize ?? target!.PoolSize;
        var reserveSize = settings?.ReserveSize ?? target!.ReserveSize;
        var desired = poolSize + reserveSize;
        var seen = state.AccountIds.Distinct().ToList();
        var loaded = await accounts.LoadAsync(seen, ct);
        seen = seen.Where(loaded.ContainsKey).ToList();
        var unavailable = false;
        while (seen.Count < desired) {
            try {
                var account = await RegisterAccountAsync(ct);
                seen.Add(account.Id);
                state.LastError = null;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception exception) {
                unavailable = true;
                state.LastError = "WARP registration unavailable; using saved accounts";
                logger.LogWarning(exception, "LocalWarp account registration failed on node {NodeId}",
                    localConfiguration.Value.NodeId);
                break;
            }
        }

        state.AccountIds = seen.Distinct().ToList();
        loaded = await accounts.LoadAsync(state.AccountIds, ct);
        var protocols = (settings?.Protocols ?? target.Protocols).Distinct().ToArray();
        var supportedAccounts = protocols.ToDictionary(protocol => protocol,
            protocol => state.AccountIds.Where(id => loaded.TryGetValue(id, out var account) &&
                                                     Supports(account, protocol)).ToArray());
        var all = new List<(Guid AccountId, WarpScanProtocol Protocol, WarpScanEndpoint Endpoint,
            WarpAmneziaWgOptions? Awg, string? Sni)>();
        var ingress = Normalize(settings?.IngressFilter ?? target.IngressFilter);
        var egress = Normalize(settings?.EgressFilter ?? target.EgressFilter);
        var mode = settings?.SelectionMode ?? target.SelectionMode;
        var effectiveDesired = desired;
        foreach (var protocol in protocols) {
            var accountIds = supportedAccounts[protocol];
            if (accountIds.Length == 0) continue;
            var accountId = accountIds[0];
            var account = loaded[accountId];
            try {
                state.Phase = NodeWarpPhase.Scanning;
                _state = state;
                var awg = protocol == WarpScanProtocol.AmneziaWg ? state.DiscoveredAmneziaWg : null;
                var sni = protocol switch {
                    WarpScanProtocol.Masque => state.DiscoveredMasqueSni,
                    WarpScanProtocol.MasqueH2 => state.DiscoveredMasqueH2Sni,
                    _ => null
                };
                var result = await ScanProtocolAsync(protocol, account, awg, sni, ct);
                if (ShouldEscalate(protocol, result.Count(item => !item.TornDown)) &&
                    protocol == WarpScanProtocol.AmneziaWg) {
                    var junk = await FindJunkAsync(account, ct);
                    if (junk.BestAmneziaWg is { } found) state.DiscoveredAmneziaWg = found;
                    result = await ScanProtocolAsync(protocol, account, state.DiscoveredAmneziaWg, null, ct);
                }

                if (ShouldEscalate(protocol, result.Count(item => !item.TornDown)) &&
                    protocol is WarpScanProtocol.Masque or WarpScanProtocol.MasqueH2) {
                    var sniResult = await FindSniAsync(protocol, accountId, ct);
                    if (!string.IsNullOrWhiteSpace(sniResult.BestServerName)) {
                        if (protocol == WarpScanProtocol.Masque) state.DiscoveredMasqueSni = sniResult.BestServerName;
                        else state.DiscoveredMasqueH2Sni = sniResult.BestServerName;
                    }

                    result = await ScanProtocolAsync(protocol, account, null, sniResult.BestServerName, ct);
                }

                if (protocol == WarpScanProtocol.AmneziaWg && result.BestAmneziaWg is { } effectiveAwg)
                    state.DiscoveredAmneziaWg = effectiveAwg;
                if (protocol is WarpScanProtocol.Masque or WarpScanProtocol.MasqueH2 &&
                    !string.IsNullOrWhiteSpace(result.BestServerName)) {
                    if (protocol == WarpScanProtocol.Masque) state.DiscoveredMasqueSni = result.BestServerName;
                    else state.DiscoveredMasqueH2Sni = result.BestServerName;
                }

                var live = result.Where(item => !item.TornDown).ToList();
                all.AddRange(live.Select(endpoint => (accountId, protocol, endpoint,
                    protocol == WarpScanProtocol.AmneziaWg ? result.BestAmneziaWg ?? state.DiscoveredAmneziaWg : null,
                    protocol is WarpScanProtocol.Masque or WarpScanProtocol.MasqueH2
                        ? result.BestServerName ?? sni ?? (protocol == WarpScanProtocol.Masque
                            ? state.DiscoveredMasqueSni
                            : state.DiscoveredMasqueH2Sni)
                        : null)));
                if (mode == WarpPoolSelectionMode.Priority) {
                    var filteredCount = live.Count(endpoint => Match(ingress, endpoint.Colocation) &&
                                                               Match(egress, endpoint.Country));
                    if (filteredCount >= effectiveDesired) break;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception exception) {
                logger.LogWarning(exception, "LocalWarp {Protocol} scan failed on node {NodeId}", protocol,
                    localConfiguration.Value.NodeId);
                state.LastError = $"{protocol} scan failed";
            }
        }

        var alive = all.Select(row => row.Endpoint).ToArray();
        state.RecentCandidates = alive.OrderBy(endpoint => endpoint.LossPercent ?? double.PositiveInfinity)
            .ThenBy(endpoint => endpoint.RttMilliseconds ?? double.PositiveInfinity).Take(25).ToList();
        state.SeenIngressColocations = Count(alive, endpoint => endpoint.Colocation);
        state.SeenEgressCountries = Count(alive, endpoint => endpoint.Country);
        var eligible = all.Where(row => Match(ingress, row.Endpoint.Colocation) &&
                                        Match(egress, row.Endpoint.Country)).ToList();
        var pool = BuildPool(eligible, supportedAccounts, mode, desired);

        var healthy = state.ActivePool.Count >= poolSize &&
                      await routerRuntime.GetStatusAsync(localConfiguration.Value.NodeId, ct)
                          .Then(status =>
                              status?.Exits.Any(exit => _exitIds.Contains(exit.ExitId) && exit.Available) == true);
        var settingsMatch = PoolMatches(state.ActivePool, protocols, ingress, egress, poolSize, desired);
        var changed = policyChanged || _policyChanged || !settingsMatch;
        var swapAllowed = manual || changed || state.ActivePool.Count == 0 || (!healthy &&
                                                                               (!state.LastPoolSwapAt.HasValue ||
                                                                                   DateTimeOffset.UtcNow -
                                                                                   state.LastPoolSwapAt >=
                                                                                   PoolSwapCooldown));
        state.LastScanAt = DateTimeOffset.UtcNow;
        if (!unavailable && state.LastError == "WARP registration unavailable; using saved accounts")
            state.LastError = null;
        if (pool.Count < poolSize) {
            if (pool.Count == 0) {
                swapAllowed = false;
                if (manual || changed || state.ActivePool.Count == 0) {
                    state.ActivePool = [];
                    state.LastPoolSwapAt = DateTimeOffset.UtcNow;
                    state.Phase = NodeWarpPhase.Failed;
                    swapAllowed = true;
                }
                else state.Phase = NodeWarpPhase.Degraded;
            }
            else if (swapAllowed) {
                state.ActivePool = pool;
                state.LastPoolSwapAt = DateTimeOffset.UtcNow;
                state.Phase = NodeWarpPhase.Degraded;
            }
            else state.Phase = healthy ? NodeWarpPhase.Ready : NodeWarpPhase.Degraded;
        }
        else if (swapAllowed) {
            state.ActivePool = pool;
            state.LastPoolSwapAt = DateTimeOffset.UtcNow;
            state.Phase = pool.Count >= poolSize ? NodeWarpPhase.Ready : NodeWarpPhase.Degraded;
        }
        else state.Phase = healthy ? NodeWarpPhase.Ready : NodeWarpPhase.Degraded;

        _state = state;
        await NotifyAsync(ct);
        if (swapAllowed) await services.GetRequiredService<SingBoxService>().RegenerateAndApplyConfigAsync(ct);
    }

    internal static bool PoolMatches(IReadOnlyList<NodeWarpPoolSlot> pool, IReadOnlyList<WarpScanProtocol> protocols,
        WarpLocationFilter ingress, WarpLocationFilter egress, int poolSize, int desired) {
        return pool.Count >= poolSize && pool.Count <= desired && pool.All(slot => protocols.Contains(slot.Protocol) &&
            Match(ingress, slot.Colocation) &&
            Match(egress, slot.Country));
    }

    internal static List<NodeWarpPoolSlot> BuildPool(
        List<(Guid AccountId, WarpScanProtocol Protocol, WarpScanEndpoint Endpoint,
            WarpAmneziaWgOptions? Awg, string? Sni)> scanned,
        IReadOnlyDictionary<WarpScanProtocol, Guid[]> supportedAccounts,
        WarpPoolSelectionMode mode, int maximum) {
        if (maximum <= 0) return [];

        var candidates = BuildPoolCandidates(scanned, mode);
        var usedAccountIds = new HashSet<Guid>();
        var pool = new List<NodeWarpPoolSlot>(Math.Min(maximum, candidates.Count));
        foreach (var candidate in candidates) {
            if (!supportedAccounts.TryGetValue(candidate.Protocol, out var accountIds)) continue;
            var accountId = accountIds.FirstOrDefault(id => !usedAccountIds.Contains(id));
            if (accountId == Guid.Empty) continue;
            usedAccountIds.Add(accountId);
            pool.Add(new NodeWarpPoolSlot(accountId, candidate.Protocol, candidate.Endpoint.Ip,
                candidate.Endpoint.Port, candidate.Endpoint.Colocation, candidate.Endpoint.Country,
                candidate.Endpoint.LossPercent, candidate.Endpoint.RttMilliseconds, candidate.Awg, candidate.Sni));
            if (pool.Count == maximum) break;
        }

        return pool;
    }

    private static List<(Guid AccountId, WarpScanProtocol Protocol, WarpScanEndpoint Endpoint,
        WarpAmneziaWgOptions? Awg, string? Sni)> BuildPoolCandidates(
        List<(Guid AccountId, WarpScanProtocol Protocol, WarpScanEndpoint Endpoint,
            WarpAmneziaWgOptions? Awg, string? Sni)> scanned, WarpPoolSelectionMode mode) {
        var endpointsByProtocol = scanned.GroupBy(row => row.Protocol).ToDictionary(group => group.Key,
            group => group.GroupBy(row => (row.Endpoint.Ip, row.Endpoint.Port))
                .Select(group => group.OrderBy(row => row.Endpoint.LossPercent ?? double.PositiveInfinity)
                    .ThenBy(row => row.Endpoint.RttMilliseconds ?? double.PositiveInfinity).First()).ToList());
        var result = new List<(Guid AccountId, WarpScanProtocol Protocol, WarpScanEndpoint Endpoint,
            WarpAmneziaWgOptions? Awg, string? Sni)>();
        var protocols = scanned.Select(row => row.Protocol).Distinct().ToArray();
        if (mode == WarpPoolSelectionMode.Priority) {
            foreach (var protocol in protocols) {
                if (!endpointsByProtocol.TryGetValue(protocol, out var list) || list.Count == 0) continue;
                result.AddRange(list.Select(row => (row.AccountId, protocol, row.Endpoint, row.Awg, row.Sni)));
            }

            return result;
        }

        var indices = protocols.ToDictionary(protocol => protocol, _ => 0);
        var usedEndpoints = new HashSet<(string Ip, int Port)>();
        while (protocols.Any(protocol => endpointsByProtocol.TryGetValue(protocol, out var list) &&
                                         indices[protocol] < list.Count)) {
            foreach (var protocol in protocols) {
                if (!endpointsByProtocol.TryGetValue(protocol, out var list) || indices[protocol] >= list.Count)
                    continue;
                var row = list[indices[protocol]++];
                if (usedEndpoints.Add((row.Endpoint.Ip, row.Endpoint.Port)))
                    result.Add((row.AccountId, protocol, row.Endpoint, row.Awg, row.Sni));
            }
        }

        return result;
    }

    internal static bool ShouldEscalate(WarpScanProtocol protocol, int liveEndpointCount) {
        return liveEndpointCount == 0 && protocol is WarpScanProtocol.AmneziaWg or WarpScanProtocol.Masque or
            WarpScanProtocol.MasqueH2;
    }

    private async Task<ScanResult> ScanProtocolAsync(WarpScanProtocol protocol, EntityWarpAccount account,
        WarpAmneziaWgOptions? awg, string? sni, CancellationToken ct) {
        var progress = new ScanCapture();
        await runner.ScanAsync(new WarpScanRequest(localConfiguration.Value.NodeId, protocol,
                GetAccountGuid(account), _registrationNodeId,
                Interface: _nodeSettings?.BindInterface, AmneziaWg: awg, ServerName: sni), Credentials(account),
            progress, ct, Guid.NewGuid());
        return progress.Output;
    }

    private async Task<ScanResult> FindJunkAsync(EntityWarpAccount account, CancellationToken ct) {
        var progress = new ScanCapture();
        await runner.FindJunkAsync(new WarpFindJunkRequest(localConfiguration.Value.NodeId,
                GetAccountGuid(account), _registrationNodeId), Credentials(account),
            progress, ct, Guid.NewGuid());
        return progress.Output;
    }

    private async Task<ScanResult> FindSniAsync(WarpScanProtocol protocol, Guid accountId, CancellationToken ct) {
        var account = await accounts.LoadAsync([accountId], ct);
        var progress = new ScanCapture();
        await runner.FindSniAsync(new WarpFindSniRequest(localConfiguration.Value.NodeId, protocol, accountId,
            _registrationNodeId), Credentials(account[accountId]), progress, ct, Guid.NewGuid());
        return progress.Output;
    }

    private async Task<WarpAccountSummaryResponse> RegisterAccountAsync(CancellationToken ct) {
        try { return await runner.RegisterAsync(true, ct, Guid.NewGuid()).Then(json => SaveRegisteredAsync(json, ct)); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch {
            var fallback = _registrationNodeId ?? (await GetNodesAsync(ct)
                .Then(nodes => nodes.FirstOrDefault(node =>
                    node.NodeId != localConfiguration.Value.NodeId && node.JoinMembershipCommitted)))?.NodeId;
            if (fallback is null || fallback == localConfiguration.Value.NodeId) throw;
            return await meshClient.RegisterAsync(fallback.Value,
                new WarpAccountRegistrationRequest(fallback.Value), ct);
        }
    }

    private Task<WarpAccountSummaryResponse> SaveRegisteredAsync(string json, CancellationToken ct) {
        return accounts.ImportWarpScoutAccountJsonAsync("LocalWarp", json, ct);
    }

    private async Task<List<EntityClusterNode>> GetNodesAsync(CancellationToken ct) {
        using var session = documentStore.OpenAsyncSession();
        return await session.Advanced.LoadStartingWithAsync<EntityClusterNode>("EntityClusterNodes/",
            pageSize: int.MaxValue, token: ct).Then(entities => entities.ToList());
    }

    private static IEnumerable<Guid> EligibleNodeIds(IEnumerable<EntityClusterNode> nodes) {
        return nodes.Where(node => !node.SiteOnly && (node.JoinSecret is null || node.JoinMembershipCommitted))
            .Select(node => node.NodeId);
    }

    private static List<(LocalWarpExitTarget Target, HashSet<Guid> ExitIds)> GetUsedTargets(
        RouterConfiguration router, Guid localNodeId, IEnumerable<Guid> nodeIds) {
        if (!router.Enabled) return [];
        var nodes = nodeIds.ToArray();
        var resolver = new RouterPolicyResolver(new RouterSettingsDto {
            Exits = router.Exits, Policies = router.Policies, NodeTags = router.NodeTags
        }, nodes);
        var used = new HashSet<RouterExit>();
        foreach (var rule in router.Rules.Where(rule => rule.Enabled)) {
            var policy = resolver.ResolveRoute(rule.Route);
            if (policy is not null) {
                AddPolicy(policy, RouterRouteCompiler.IsRuleApplicable(rule, localNodeId),
                    nodes.Any(id => id != localNodeId && RouterRouteCompiler.IsRuleApplicable(rule, id)));
            }
        }

        foreach (var id in nodes.Append(localNodeId).Distinct()) {
            var route = router.NodeDefaultRoutes.FirstOrDefault(item => item.NodeId == id)?.Route ??
                        router.DefaultRoute;
            if (resolver.ResolveRoute(route) is { } policy) AddPolicy(policy, id == localNodeId, id != localNodeId);
        }

        return used.GroupBy(exit => (LocalWarpExitTarget)exit.Target)
            .Select(group => (group.Key, group.Select(exit => exit.Id).ToHashSet())).ToList();

        void AddPolicy(RouterPolicy policy, bool usedLocally, bool usedRemotely) {
            if (!usedLocally && !usedRemotely) return;
            foreach (var tier in policy.Tiers)
            foreach (var atomic in resolver.ResolveTier(tier).Included) {
                if (atomic.Exit is { Target: LocalWarpExitTarget } exit &&
                    RouterPolicyResolver.IsHostedOn(exit, localNodeId) &&
                    (usedLocally || exit.AllowMeshFallback))
                    used.Add(exit);
            }
        }
    }

    private static bool Supports(EntityWarpAccount account, WarpScanProtocol protocol) {
        return protocol switch {
            WarpScanProtocol.WireGuard or WarpScanProtocol.AmneziaWg => account.HasWireGuard,
            WarpScanProtocol.Masque or WarpScanProtocol.MasqueH2 => account.HasMasque,
            _ => false
        };
    }

    private static NodeWarpState? Clone(NodeWarpState? state) {
        return state is null
            ? null
            : JsonSerializer.Deserialize<NodeWarpState>(JsonSerializer.Serialize(state));
    }

    private static WarpScoutCredentials Credentials(EntityWarpAccount account) {
        return new WarpScoutCredentials {
            WireGuardPrivateKey = account.WireGuardPrivateKey, WireGuardPeerPublicKey = account.WireGuardPeerPublicKey,
            WireGuardIpv4 = account.WireGuardIpv4, WireGuardIpv6 = account.WireGuardIpv6,
            MasquePrivateKey = account.MasquePrivateKey, MasquePeerPublicKey = account.MasquePeerPublicKey,
            MasqueIpv4 = account.MasqueIpv4, MasqueIpv6 = account.MasqueIpv6
        };
    }

    internal static bool IsEffectivePoolSizeValid(int poolSize, int reserveSize) {
        return poolSize + reserveSize <= 16;
    }

    internal static bool ShouldActivate(bool routerEnabled, LocalWarpExitTarget? target, bool disabled, bool forceScan,
        bool targetIsRouted) {
        return routerEnabled && target is not null && !disabled && (forceScan || targetIsRouted);
    }

    internal static IReadOnlySet<Guid> GetUsedLocalWarpExitIds(RouterConfiguration router, Guid localNodeId,
        IEnumerable<Guid> nodes) {
        return GetUsedTargets(router, localNodeId, nodes).SelectMany(item => item.ExitIds).ToHashSet();
    }

    internal static List<NodeWarpPoolSlot> SelectPool(List<(Guid AccountId, WarpScanProtocol Protocol,
            WarpScanEndpoint Endpoint, WarpAmneziaWgOptions? Awg, string? Sni)> rows,
        WarpPoolSelectionMode mode, int maximum) {
        if (maximum <= 0) return [];
        var selected = new List<(Guid AccountId, WarpScanProtocol Protocol, WarpScanEndpoint Endpoint,
            WarpAmneziaWgOptions? Awg, string? Sni)>();
        var protocols = rows.Select(row => row.Protocol).Distinct().ToArray();
        if (mode == WarpPoolSelectionMode.Priority) {
            foreach (var protocol in protocols) {
                foreach (var row in rows.Where(row => row.Protocol == protocol)
                             .GroupBy(row => (row.Endpoint.Ip, row.Endpoint.Port)).Select(group => group.First())) {
                    if (selected.All(item => item.AccountId != row.AccountId)) selected.Add(row);
                    if (selected.Count == maximum) break;
                }

                if (selected.Count > 0) break;
            }
        }
        else {
            var lists = protocols.ToDictionary(protocol => protocol, protocol => rows
                .Where(row => row.Protocol == protocol)
                .GroupBy(row => (row.Endpoint.Ip, row.Endpoint.Port)).Select(group => group.First()).ToList());
            var indices = protocols.ToDictionary(protocol => protocol, _ => 0);
            while (selected.Count < maximum) {
                var added = false;
                foreach (var protocol in protocols) {
                    var list = lists[protocol];
                    var index = indices[protocol];
                    while (index < list.Count && selected.Any(item => item.Endpoint.Ip == list[index].Endpoint.Ip &&
                                                                      item.Endpoint.Port == list[index].Endpoint.Port))
                        index++;
                    indices[protocol] = index;
                    if (index >= list.Count) continue;
                    var row = list[index];
                    indices[protocol]++;
                    if (selected.Any(item => item.AccountId == row.AccountId)) continue;
                    selected.Add(row);
                    added = true;
                    if (selected.Count == maximum) break;
                }

                if (!added) break;
            }
        }

        return selected.Take(maximum).Select(row => new NodeWarpPoolSlot(row.AccountId, row.Protocol,
            row.Endpoint.Ip, row.Endpoint.Port, row.Endpoint.Colocation, row.Endpoint.Country,
            row.Endpoint.LossPercent, row.Endpoint.RttMilliseconds, row.Awg, row.Sni)).ToList();
    }

    private static List<NodeWarpLocationCount> Count(IEnumerable<WarpScanEndpoint> endpoints,
        Func<WarpScanEndpoint, string?> selector) {
        return endpoints
            .Where(endpoint => !string.IsNullOrWhiteSpace(selector(endpoint)))
            .GroupBy(endpoint => selector(endpoint)!, StringComparer.OrdinalIgnoreCase)
            .Select(group => new NodeWarpLocationCount(group.Key, group.Count(),
                group.Min(endpoint => endpoint.RttMilliseconds))).ToList();
    }

    private static WarpLocationFilter Normalize(WarpLocationFilter? filter) {
        return filter is null
            ? new WarpLocationFilter()
            : new WarpLocationFilter {
                Mode = filter.Mode, Codes = filter.Codes.Select(code => code.Trim().ToUpperInvariant()).ToList()
            };
    }

    private static bool Match(WarpLocationFilter filter, string? value) {
        return filter.Mode switch {
            WarpLocationFilterMode.Any => true,
            WarpLocationFilterMode.AllowOnly => value is not null &&
                                                filter.Codes.Contains(value.Trim().ToUpperInvariant()),
            WarpLocationFilterMode.Exclude => value is null || !filter.Codes.Contains(value.Trim().ToUpperInvariant()),
            _ => false
        };
    }

    private Task NotifyAsync(CancellationToken ct) {
        return services.GetRequiredService<NodeStatusReporter>().NotifyWarpStateChangedAsync(ct);
    }

    private static Guid GetAccountGuid(EntityWarpAccount account) {
        return Guid.Parse(account.Id.AsSpan("WarpAccounts/".Length));
    }

    private sealed class ScanCapture : IProgress<WarpScanEvent> {
        private readonly List<WarpScanEndpoint> _endpoints = [];
        private WarpAmneziaWgOptions? _bestAmneziaWg;
        private string? _bestServerName;
        private string? _error;

        public ScanResult Output {
            get => new(_endpoints.ToArray(), _bestAmneziaWg, _bestServerName, _error);
        }

        public void Report(WarpScanEvent value) {
            if (value.FinalEndpoints is { } endpoints) {
                _endpoints.Clear();
                _endpoints.AddRange(endpoints);
            }
            else if (value.Endpoint is { } endpoint) _endpoints.Add(endpoint);

            _bestAmneziaWg = value.BestAmneziaWg ?? _bestAmneziaWg;
            _bestServerName = value.BestServerName ?? _bestServerName;
            _error = value.Error ?? _error;
        }
    }

    private sealed record ScanResult(
        IReadOnlyList<WarpScanEndpoint> Endpoints,
        WarpAmneziaWgOptions? BestAmneziaWg,
        string? BestServerName,
        string? Error) : IReadOnlyList<WarpScanEndpoint> {
        public int Count {
            get => Endpoints.Count;
        }

        public WarpScanEndpoint this[int index] {
            get => Endpoints[index];
        }

        public IEnumerator<WarpScanEndpoint> GetEnumerator() {
            return Endpoints.GetEnumerator();
        }

        IEnumerator IEnumerable.GetEnumerator() {
            return GetEnumerator();
        }
    }
}