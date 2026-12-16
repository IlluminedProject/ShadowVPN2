using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Infrastructure.Extensions;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Exceptions;
using ShadowVPN2.Infrastructure.Configurations;
using ShadowVPN2.WarpScout;

namespace ShadowVPN2.Data.Routing;

public sealed class WarpScoutService(
    WarpScoutRunner runner,
    WarpAccountService accounts,
    NodeService nodes,
    WarpScoutMeshClient meshClient,
    IOptions<LocalConfiguration> localConfiguration,
    ILogger<WarpScoutService> logger) {
    private const int MaxRecent = 32;
    private readonly ConcurrentDictionary<Guid, Guid> _activeByNode = new();
    private readonly ConcurrentDictionary<Guid, ScanJob> _jobs = new();
    private readonly Lock _remoteScanGate = new();
    private readonly OrderedDictionary<Guid, Guid> _remoteScanNodes = new(MaxRecent);

    public async Task<WarpAccountSummaryResponse> ImportAccountAsync(string name, string json,
        CancellationToken ct = default) {
        var nodeId = localConfiguration.Value.NodeId;
        var started = Stopwatch.GetTimestamp();
        try {
            if (Encoding.UTF8.GetByteCount(json) > WarpAccountImportRequest.MaxBytes)
                throw new AppException(StatusCodes.Status413PayloadTooLarge, "The WARP account file is too large.");
            var account = await accounts.ImportWarpScoutAccountJsonAsync(name, json, ct);
            logger.LogInformation(
                "Imported WARP account {AccountId} on node {NodeId} with MASQUE={HasMasque} in {ElapsedMs:F0} ms",
                account.Id, nodeId, account.HasMasque, Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            return account;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or AppException) {
            var status = (exception as AppException)?.StatusCode ?? StatusCodes.Status400BadRequest;
            logger.LogWarning("Rejected WARP account import on node {NodeId} with status {StatusCode}", nodeId, status);
            throw new AppException(status, "The WARP account file is invalid or exceeds the size limit.");
        }
    }

    internal Task<WarpAccountSummaryResponse> RegisterLocalAsync(bool includeMasque, CancellationToken ct) {
        return EnsureOrRegisterAccountAsync(localConfiguration.Value.NodeId, includeMasque, ct);
    }

    public async Task<WarpAccountSummaryResponse> EnsureOrRegisterAccountAsync(Guid? registrationNodeId,
        bool includeMasque, CancellationToken ct = default) {
        var localNodeId = localConfiguration.Value.NodeId;
        var nodeId = registrationNodeId.GetValueOrDefault();
        if (nodeId == Guid.Empty)
            nodeId = localNodeId;
        if (nodeId != localNodeId) {
            logger.LogInformation(
                "Forwarding WARP registration from node {SourceNodeId} to node {NodeId} with MASQUE={IncludeMasque}",
                localNodeId, nodeId, includeMasque);
            var remote =
                await meshClient.RegisterAsync(nodeId, new WarpAccountRegistrationRequest(nodeId, includeMasque), ct);
            logger.LogInformation("Remote WARP registration returned account {AccountId} from node {NodeId}", remote.Id,
                nodeId);
            return remote;
        }

        var registrationId = Guid.NewGuid();
        var started = Stopwatch.GetTimestamp();
        logger.LogInformation(
            "Starting WARP registration {RegistrationId} on node {NodeId} with MASQUE={IncludeMasque}",
            registrationId, nodeId, includeMasque);
        try {
            var json = await runner.RegisterAsync(includeMasque, ct, registrationId);
            var account = await accounts.ImportWarpScoutAccountJsonAsync("WARP Scout", json, ct);
            logger.LogInformation(
                "WARP registration {RegistrationId} saved account {AccountId} on node {NodeId} with MASQUE={HasMasque} in {ElapsedMs:F0} ms",
                registrationId, account.Id, nodeId, account.HasMasque,
                Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            return account;
        }
        catch (ApplicationServiceException exception) {
            logger.LogWarning(
                "WARP registration {RegistrationId} failed on node {NodeId} after {ElapsedMs:F0} ms with status {StatusCode}: {Reason}",
                registrationId, nodeId, Stopwatch.GetElapsedTime(started).TotalMilliseconds, (int)exception.StatusCode,
                exception.Message);
            throw new AppException((int)exception.StatusCode, exception.Message);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) {
            logger.LogInformation("Cancelled WARP registration {RegistrationId} on node {NodeId}", registrationId,
                nodeId);
            throw;
        }
        catch (Exception exception) when (exception is ArgumentException or JsonException) {
            logger.LogWarning("WARP registration {RegistrationId} returned an invalid account on node {NodeId}",
                registrationId, nodeId);
            throw new AppException(StatusCodes.Status502BadGateway, "WarpScout returned an invalid account.");
        }
        catch (Exception exception) {
            logger.LogError(
                "WARP registration {RegistrationId} failed on node {NodeId} with unexpected error {ErrorType}",
                registrationId, nodeId, exception.GetType().Name);
            throw;
        }
    }

    public Task<WarpScanStatus> StartAsync(WarpScanRequest request, CancellationToken ct = default) {
        return StartJobAsync(request.NodeId, request.AccountId, request.RegistrationNodeId, request.Protocol, "scan",
            (job, credentials) => runner.ScanAsync(request, credentials, job, job.Token, job.Id),
            id => meshClient.StartAsync(request.NodeId, request with { AccountId = id }, ct), ct);
    }

    public Task<WarpScanStatus> FindJunkAsync(WarpFindJunkRequest request, CancellationToken ct = default) {
        return StartJobAsync(request.NodeId, request.AccountId, request.RegistrationNodeId, WarpScanProtocol.AmneziaWg,
            "find-junk",
            (job, credentials) => runner.FindJunkAsync(request, credentials, job, job.Token, job.Id),
            id => meshClient.FindJunkAsync(request.NodeId, request with { AccountId = id }, ct), ct);
    }

    public Task<WarpScanStatus> FindSniAsync(WarpFindSniRequest request, CancellationToken ct = default) {
        if (!IsMasque(request.Protocol))
            throw new AppException(StatusCodes.Status400BadRequest, "SNI discovery requires a MASQUE protocol.");
        return StartJobAsync(request.NodeId, request.AccountId, request.RegistrationNodeId, request.Protocol,
            "find-sni",
            (job, credentials) => runner.FindSniAsync(request, credentials, job, job.Token, job.Id),
            id => meshClient.FindSniAsync(request.NodeId, request with { AccountId = id }, ct), ct);
    }

    internal Task<WarpScanStatus> StartLocalAsync(WarpScanRequest request, CancellationToken ct) {
        return StartAsync(request with { NodeId = localConfiguration.Value.NodeId }, ct);
    }

    internal Task<WarpScanStatus> FindJunkLocalAsync(WarpFindJunkRequest request, CancellationToken ct) {
        return FindJunkAsync(request with { NodeId = localConfiguration.Value.NodeId }, ct);
    }

    internal Task<WarpScanStatus> FindSniLocalAsync(WarpFindSniRequest request, CancellationToken ct) {
        return FindSniAsync(request with { NodeId = localConfiguration.Value.NodeId }, ct);
    }

    internal Task<WarpScanStatus> GetLocalAsync(Guid scanId, CancellationToken ct) {
        return GetAsync(scanId, ct);
    }

    internal Task<WarpScanStatus> CancelLocalAsync(Guid scanId, CancellationToken ct) {
        return CancelAsync(scanId, ct);
    }

    private async Task<WarpScanStatus> StartJobAsync(Guid nodeId, Guid? accountId, Guid? registrationNodeId,
        WarpScanProtocol protocol, string operation, Func<ScanJob, WarpScoutCredentials, Task> run,
        Func<Guid, Task<WarpScanStatus>> forward, CancellationToken ct) {
        if (nodeId == Guid.Empty)
            throw new AppException(StatusCodes.Status400BadRequest, "A target node is required.");
        if (!await nodes.GetNodesAsync().Then(result => result.Any(candidate => candidate.NodeId == nodeId)))
            throw new AppException(StatusCodes.Status404NotFound, "The target node was not found.");

        var localNodeId = localConfiguration.Value.NodeId;
        var isLocal = nodeId == localNodeId;
        if (isLocal && !_activeByNode.TryAdd(nodeId, Guid.Empty)) {
            logger.LogWarning("Rejected WARP {Operation} on node {NodeId} because another job is active", operation,
                nodeId);
            throw new AppException(StatusCodes.Status409Conflict, "A WARP job is already running on this node.");
        }

        try {
            var registeredOn = registrationNodeId.GetValueOrDefault() == Guid.Empty ? nodeId : registrationNodeId;
            if (accountId is null) {
                logger.LogInformation(
                    "WARP {Operation} for {Protocol} on node {NodeId} needs an account from node {RegistrationNodeId}",
                    operation, protocol, nodeId, registeredOn);
                accountId = await EnsureOrRegisterAccountAsync(registeredOn, IsMasque(protocol), ct)
                    .Then(account => account.Id);
            }

            if (!isLocal) {
                logger.LogInformation(
                    "Forwarding WARP {Operation} for {Protocol} with account {AccountId} from node {SourceNodeId} to node {NodeId}",
                    operation, protocol, accountId, localNodeId, nodeId);
                var remote = await forward(accountId.Value);
                lock (_remoteScanGate) {
                    _remoteScanNodes[remote.ScanId] = nodeId;
                    if (_remoteScanNodes.Count > MaxRecent)
                        _remoteScanNodes.RemoveAt(0);
                }

                logger.LogInformation("Node {NodeId} accepted WARP {Operation} as job {ScanId}", nodeId, operation,
                    remote.ScanId);
                return remote;
            }

            var account = await accounts.LoadAsync([accountId.Value], ct)
                .Then(accountsById => accountsById.GetValueOrDefault(accountId.Value));
            if (account is null) {
                logger.LogWarning(
                    "Could not start WARP {Operation} on node {NodeId} because account {AccountId} was not found",
                    operation, nodeId, accountId);
                throw new AppException(StatusCodes.Status404NotFound, "The WARP account was not found.");
            }

            var job = new ScanJob(Guid.NewGuid(), nodeId, accountId.Value);
            var credentials = ToCredentials(account);
            _activeByNode[nodeId] = job.Id;
            _jobs[job.Id] = job;
            logger.LogInformation(
                "Starting WARP {Operation} job {ScanId} for {Protocol} on node {NodeId} with account {AccountId}",
                operation, job.Id, protocol, nodeId, accountId);
            _ = Task.Run(() => RunAsync(job, operation, protocol, () => run(job, credentials)), CancellationToken.None);
            return job.Snapshot();
        }
        catch {
            if (isLocal)
                _activeByNode.TryRemove(nodeId, out _);
            throw;
        }
    }

    public Task<WarpScanStatus> GetAsync(Guid scanId, CancellationToken ct = default) {
        ct.ThrowIfCancellationRequested();
        if (_jobs.TryGetValue(scanId, out var job))
            return Task.FromResult(job.Snapshot());
        if (TryGetRemoteScanNode(scanId, out var remoteNode))
            return meshClient.GetAsync(remoteNode, scanId, ct);
        throw new AppException(StatusCodes.Status404NotFound, "WARP scan was not found.");
    }

    public Task<WarpScanStatus> CancelAsync(Guid scanId, CancellationToken ct = default) {
        ct.ThrowIfCancellationRequested();
        if (_jobs.TryGetValue(scanId, out var job)) {
            if (job.TryStop())
                logger.LogInformation("Stop requested for WARP job {ScanId} on node {NodeId}", scanId, job.NodeId);
            return Task.FromResult(job.Snapshot());
        }

        if (TryGetRemoteScanNode(scanId, out var remoteNode)) {
            logger.LogInformation(
                "Forwarding stop request for WARP job {ScanId} from node {SourceNodeId} to node {NodeId}",
                scanId, localConfiguration.Value.NodeId, remoteNode);
            return meshClient.CancelAsync(remoteNode, scanId, ct);
        }

        throw new AppException(StatusCodes.Status404NotFound, "WARP scan was not found.");
    }

    private bool TryGetRemoteScanNode(Guid scanId, out Guid nodeId) {
        lock (_remoteScanGate)
            return _remoteScanNodes.TryGetValue(scanId, out nodeId);
    }

    private async Task RunAsync(ScanJob job, string operation, WarpScanProtocol protocol, Func<Task> run) {
        var started = Stopwatch.GetTimestamp();
        try {
            await run();
            job.Complete();
        }
        catch (OperationCanceledException) when (job.Token.IsCancellationRequested) {
            job.Cancelled();
        }
        catch (ApplicationServiceException exception) {
            logger.LogWarning("WARP job {ScanId} failed with status {StatusCode}: {Reason}", job.Id,
                (int)exception.StatusCode, exception.Message);
            job.Fail(exception.Message);
        }
        catch (Exception exception) {
            logger.LogError("WARP job {ScanId} failed with unexpected error {ErrorType}", job.Id,
                exception.GetType().Name);
            job.Fail("WARP discovery failed on the target node.");
        }
        finally {
            var (state, phase, done, total, working, tornDown, hasSettings) = job.GetOutcome();
            logger.LogInformation(
                "WARP {Operation} job {ScanId} for {Protocol} on node {NodeId} ended as {State} in {ElapsedMs:F0} ms at {Phase} ({Done}/{Total}), with {Working} usable endpoints, {TornDown} torn down, settings returned={HasSettings}",
                operation, job.Id, protocol, job.NodeId, state, Stopwatch.GetElapsedTime(started).TotalMilliseconds,
                phase, done, total, working, tornDown, hasSettings);
            _activeByNode.TryRemove(new KeyValuePair<Guid, Guid>(job.NodeId, job.Id));
            TrimRecent();
        }
    }

    private void TrimRecent() {
        if (_jobs.Count <= MaxRecent) return;
        foreach (var item in _jobs.Values.OrderBy(job => job.CreatedAt)) {
            if (_jobs.Count <= MaxRecent) break;
            if (item.IsFinished) _jobs.TryRemove(item.Id, out _);
        }
    }

    private static bool IsMasque(WarpScanProtocol protocol) {
        return protocol is WarpScanProtocol.Masque or WarpScanProtocol.MasqueH2;
    }

    private static WarpScoutCredentials ToCredentials(EntityWarpAccount account) {
        return new WarpScoutCredentials {
            WireGuardPrivateKey = account.WireGuardPrivateKey,
            WireGuardPeerPublicKey = account.WireGuardPeerPublicKey,
            WireGuardIpv4 = account.WireGuardIpv4,
            WireGuardIpv6 = account.WireGuardIpv6,
            MasquePrivateKey = account.MasquePrivateKey,
            MasquePeerPublicKey = account.MasquePeerPublicKey,
            MasqueIpv4 = account.MasqueIpv4,
            MasqueIpv6 = account.MasqueIpv6
        };
    }

    private sealed class ScanJob(Guid id, Guid nodeId, Guid accountId) : IProgress<WarpScanEvent> {
        private readonly CancellationTokenSource _cancellation = new();
        private readonly HashSet<WarpScanEndpoint> _endpoints = [];
        private readonly Lock _gate = new();
        private WarpAmneziaWgOptions? _bestAwg;
        private string? _bestSni;
        private int _done;
        private string? _error;
        private string _phase = "starting";
        private WarpScanState _state = WarpScanState.Running;
        private int _total;
        public Guid Id { get; } = id;
        public Guid NodeId { get; } = nodeId;
        public DateTimeOffset CreatedAt { get; } = DateTimeOffset.UtcNow;

        public CancellationToken Token {
            get => _cancellation.Token;
        }

        public bool IsFinished {
            get {
                lock (_gate) return _state is not (WarpScanState.Running or WarpScanState.Stopping);
            }
        }

        public void Report(WarpScanEvent value) {
            lock (_gate) {
                if (value.Phase is { } phase) {
                    _phase = phase;
                    _done = value.Done;
                    _total = value.Total;
                }

                if (value.Endpoint is { } endpoint)
                    _endpoints.Add(endpoint);
                if (value.FinalEndpoints is { } finalEndpoints) {
                    _endpoints.Clear();
                    _endpoints.UnionWith(finalEndpoints);
                }

                _bestAwg = value.BestAmneziaWg ?? _bestAwg;
                _bestSni = value.BestServerName ?? _bestSni;
                _error = value.Error ?? _error;
            }
        }

        public bool TryStop() {
            lock (_gate) {
                if (_state != WarpScanState.Running)
                    return false;
                _state = WarpScanState.Stopping;
            }

            _cancellation.Cancel();
            return true;
        }

        public void Complete() {
            lock (_gate) _state = WarpScanState.Completed;
        }

        public void Cancelled() {
            lock (_gate) _state = WarpScanState.Cancelled;
        }

        public void Fail(string error) {
            lock (_gate) {
                _state = WarpScanState.Failed;
                _error = error;
            }
        }

        public (WarpScanState State, string Phase, int Done, int Total, int Working, int TornDown, bool HasSettings)
            GetOutcome() {
            lock (_gate) {
                var tornDown = _endpoints.Count(endpoint => endpoint.TornDown);
                return (_state, _phase, _done, _total, _endpoints.Count - tornDown, tornDown,
                    _bestAwg is not null || _bestSni is not null);
            }
        }

        public WarpScanStatus Snapshot() {
            lock (_gate) {
                var endpoints = _endpoints.OrderBy(e => e.TornDown)
                    .ThenBy(e => e.LossPercent ?? double.PositiveInfinity)
                    .ThenBy(e => e.RttMilliseconds ?? double.PositiveInfinity).ToArray();
                return new WarpScanStatus(Id, NodeId, accountId, _state, _phase, _done, _total, endpoints,
                    _bestAwg, _bestSni, _error);
            }
        }
    }
}