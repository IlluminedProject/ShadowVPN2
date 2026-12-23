using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Channels;
using Microsoft.Extensions.Options;
using Raven.Client.Documents;
using Raven.Client.Documents.Changes;
using ShadowVPN2.Data.Certificates;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Data.SingBox.Models;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Proxy;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Infrastructure.Authentication;
using ShadowVPN2.Infrastructure.Configurations;

namespace ShadowVPN2.Data;

public class SingBoxService(
    ILogger<SingBoxService> logger,
    IDocumentStore documentStore,
    IOptions<LocalConfiguration> localConfiguration,
    IEnumerable<ISingBoxConfigContributor> contributors,
    GlobalConfigurationService globalConfigurationService,
    ManagedCertificateService managedCertificateService,
    SingBoxProcessManager processManager,
    IEnumerable<ISingBoxExtension> extensions,
    IHostApplicationLifetime applicationLifetime,
    SingBoxRuntimeClient runtimeClient,
    SingBoxRuntimeEndpoint runtimeEndpoint,
    MeshService? meshService = null)
    : BackgroundService {
    public static readonly JsonSerializerOptions SerializerOptions = new() {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private static readonly TimeSpan[] RegenerationRetryDelays = [
        TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(4),
        TimeSpan.FromSeconds(8), TimeSpan.FromSeconds(16), TimeSpan.FromSeconds(30)
    ];

    private readonly SemaphoreSlim _configurationGate = new(1, 1);
    private readonly ISingBoxExtension[] _extensions = extensions.ToArray();
    private readonly CancellationTokenSource _lifetime = new();
    private readonly SingBoxProcessHandle _process = processManager.Create("proxy");
    private readonly RegenerationRequests _regenerationRequests = new();
    private int _disposed;
    private volatile bool _siteOnly;

    public bool IsRunning { get => _process.IsRunning; }
    public bool IsSiteOnly { get => _siteOnly; }

    public async Task InitializeModeAsync(CancellationToken ct) {
        using var session = documentStore.OpenAsyncSession();
        var localNode = await session.Query<EntityClusterNode>()
            .FirstOrDefaultAsync(node => node.NodeId == localConfiguration.Value.NodeId, ct);
        _siteOnly = localNode?.SiteOnly == true;
    }

    public override async Task StartAsync(CancellationToken cancellationToken) {
        _process.SetProcessStartedCallback(OnProxyStartedAsync);
        await InitializeModeAsync(cancellationToken);
        await base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        logger.LogInformation("SingBoxService starting");
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var registration = applicationLifetime.ApplicationStarted.Register(() => started.TrySetResult());
        await started.Task.WaitAsync(stoppingToken);
        globalConfigurationService.ConfigurationChanged += OnConfigurationChanged;
        managedCertificateService.CertificatesChanged += OnCertificatesChanged;
        if (meshService != null) meshService.MeshReady += OnMeshReady;
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, _lifetime.Token);
        await ObserveChangesAsync(documentStore.Changes(), RegenerateCoreAsync,
            ReadRuleSetContentGenerationAsync, logger, TimeProvider.System, cancellation.Token, _regenerationRequests);
    }

    private async Task<long> ReadRuleSetContentGenerationAsync(CancellationToken ct) {
        using var session = documentStore.OpenAsyncSession();
        var index = await session.LoadAsync<EntityRouterRuleSetIndex>(EntityRouterRuleSetIndex.DocumentId, ct);
        return index?.ContentGeneration ?? 0;
    }

    internal static async Task ObserveChangesAsync(IDatabaseChanges changes,
        Func<CancellationToken, Task<bool>> regenerate,
        Func<CancellationToken, Task<long>> readRuleSetContentGeneration, ILogger logger, TimeProvider timeProvider,
        CancellationToken stoppingToken, RegenerationRequests? requests = null) {
        requests ??= new RegenerationRequests();
        var clients = changes.ForDocumentsInCollection<EntityClient>();
        var nodes = changes.ForDocumentsInCollection<EntityClusterNode>();
        var externalProxies = changes.ForDocumentsInCollection<EntityExternalProxy>();
        var ruleSetIndex = changes.ForDocument(EntityRouterRuleSetIndex.DocumentId);
        long? previousGeneration = null;
        var retryRequired = false;
        var failures = 0;
        var observer = new ActionObserver<DocumentChange>(_ => requests.RequestRegeneration());
        using var clientsSubscription = clients.Subscribe(observer);
        using var nodesSubscription = nodes.Subscribe(observer);
        using var externalProxiesSubscription = externalProxies.Subscribe(observer);
        using var ruleSetIndexSubscription = ruleSetIndex.Subscribe(
            new ActionObserver<DocumentChange>(_ => requests.Signal()));

        void OnConnectionChanged(object? sender, EventArgs args) {
            if (changes.Connected) requests.RequestRegeneration();
        }

        changes.ConnectionStatusChanged += OnConnectionChanged;
        try {
            requests.Signal();
            while (true) {
                if (failures == 0) {
                    await requests.Reader.WaitToReadAsync(stoppingToken);
                }
                else {
                    using var retry = new CancellationTokenSource(RegenerationRetryDelays[failures - 1], timeProvider);
                    using var wait = CancellationTokenSource.CreateLinkedTokenSource(retry.Token, stoppingToken);
                    try {
                        await requests.Reader.WaitToReadAsync(wait.Token);
                    }
                    catch (OperationCanceledException) when (retry.IsCancellationRequested &&
                                                             !stoppingToken.IsCancellationRequested) { }
                }

                stoppingToken.ThrowIfCancellationRequested();
                var changed = requests.Reader.TryRead(out _);
                var forceRegeneration = requests.ConsumeForce();
                if (changed || forceRegeneration) failures = 0;
                long generation;
                try {
                    await changes.EnsureConnectedNow().WaitAsync(stoppingToken);
                    // Raven raises ConnectionStatusChanged before the server acknowledges the watches.
                    await Task.WhenAll(clients.EnsureSubscribedNow(), nodes.EnsureSubscribedNow(),
                            externalProxies.EnsureSubscribedNow(), ruleSetIndex.EnsureSubscribedNow())
                        .WaitAsync(stoppingToken);
                    generation = await readRuleSetContentGeneration(stoppingToken);
                }
                catch (Exception exception) when (!stoppingToken.IsCancellationRequested) {
                    if (forceRegeneration) retryRequired = true;
                    if (exception is not OperationCanceledException)
                        logger.LogWarning(exception, "Failed to reconcile sing-box change watches; retrying");
                    failures = Math.Min(failures + 1, RegenerationRetryDelays.Length);
                    continue;
                }

                if (!forceRegeneration && !retryRequired && generation == previousGeneration) {
                    failures = 0;
                    continue;
                }

                try {
                    if (await regenerate(stoppingToken)) {
                        // Only a full apply acknowledges the index generation.
                        previousGeneration = generation;
                        retryRequired = false;
                        failures = 0;
                        continue;
                    }

                    logger.LogWarning("Some indexed router rule-sets are unavailable; retrying sing-box configuration");
                }
                catch (Exception exception) when (!stoppingToken.IsCancellationRequested) {
                    logger.LogError(exception, "Failed to regenerate and apply sing-box configuration; retrying");
                }

                retryRequired = true;
                failures = Math.Min(failures + 1, RegenerationRetryDelays.Length);
            }
        }
        finally {
            changes.ConnectionStatusChanged -= OnConnectionChanged;
        }
    }

    private void OnConfigurationChanged(object? sender, EntityGlobalConfiguration e) {
        logger.LogInformation("Global configuration changed, regenerating sing-box config");
        _regenerationRequests.RequestRegeneration();
    }

    private Task OnCertificatesChanged() {
        logger.LogInformation("Managed certificates changed, regenerating sing-box config");
        _regenerationRequests.RequestRegeneration();
        return Task.CompletedTask;
    }

    private void OnMeshReady(object? sender, EventArgs e) {
        logger.LogInformation("Mesh interface ready, regenerating sing-box config");
        _regenerationRequests.RequestRegeneration();
    }

    public async Task RegenerateAndApplyConfigAsync(CancellationToken ct) {
        try {
            if (!await RegenerateCoreAsync(ct)) _regenerationRequests.RequestRegeneration();
        }
        catch (Exception) when (!ct.IsCancellationRequested && !_lifetime.IsCancellationRequested) {
            _regenerationRequests.RequestRegeneration();
            throw;
        }
    }

    private async Task<bool> RegenerateCoreAsync(CancellationToken ct) {
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(ct, _lifetime.Token);
        ct = cancellation.Token;
        await _configurationGate.WaitAsync(ct);
        try {
            ct.ThrowIfCancellationRequested();
            using var session = documentStore.OpenAsyncSession();
            var localNode = await session.Query<EntityClusterNode>()
                .FirstOrDefaultAsync(node => node.NodeId == localConfiguration.Value.NodeId, ct);
            if (localNode?.SiteOnly == true) {
                if (!_siteOnly || _process.IsRunning)
                    logger.LogInformation("Node is configured as site-only; stopping proxy sing-box");
                _siteOnly = true;
                var emptyContext = new SingBoxContext(new SingBoxConfig(), [], [], []);
                foreach (var extension in _extensions) await extension.ConfigureAsync(emptyContext, ct);
                await _process.StopAsync(ct);
                foreach (var extension in _extensions) await extension.ApplyAsync(emptyContext, ct);
                ct.ThrowIfCancellationRequested();
                return true;
            }

            _siteOnly = false;
            logger.LogInformation("Regenerating sing-box configuration");
            var configuration = await globalConfigurationService.GetAsync(ct);
            var protocols = configuration.Protocols;
            var clients = await session.Query<EntityClient>().ToListAsync(ct);
            var config = new SingBoxConfig();
            config.Log.Level = "debug";
            foreach (var contributor in contributors) await contributor.ContributeAsync(config, protocols, clients);
            var context = new SingBoxContext(config, clients, protocols, configuration.Transports);
            foreach (var extension in _extensions) await extension.ConfigureAsync(context, ct);
            config.Experimental ??= new SingBoxExperimentalConfig();
            config.Experimental.ClashApi ??= new SingBoxClashApiConfig {
                ExternalController = runtimeEndpoint.Address,
                Secret = runtimeEndpoint.Secret
            };
            var runtimeCandidate = _process.GetRuntimeApplyCandidate(config);
            var routerExtension = _extensions.OfType<RouterSingBoxExtension>().FirstOrDefault();
            var routerChanges = _process.IsRunning && routerExtension != null &&
                                await routerExtension.HasRuntimeChangesAsync(ct);
            if (runtimeCandidate != null) {
                var runtimeApplied = await TryApplyRuntimeAsync(config, runtimeCandidate, ct);
                if (runtimeApplied) {
                    try {
                        if (routerChanges) await routerExtension!.ApplyRuntimeDiffAsync(runtimeClient, ct);
                        _process.MarkRuntimeApplied(config);
                    }
                    catch (Exception exception) when (!ct.IsCancellationRequested) {
                        // The process manager skips unchanged configs, so a router-only diff must be retried.
                        if (JsonSerializer.Serialize(config, SerializerOptions) ==
                            JsonSerializer.Serialize(runtimeCandidate, SerializerOptions)) throw;
                        logger.LogWarning(exception, "Runtime configuration apply failed; falling back to restart");
                        await _process.ApplyConfigAsync(config, ct);
                    }
                }
                else await _process.ApplyConfigAsync(config, ct);
            }
            else await _process.ApplyConfigAsync(config, ct);

            foreach (var extension in _extensions) await extension.ApplyAsync(context, ct);
            ct.ThrowIfCancellationRequested();
            return routerExtension?.HasUnavailableRuleSetArtifacts != true;
        }
        finally { _configurationGate.Release(); }
    }

    private async Task OnProxyStartedAsync(CancellationToken ct) {
        var extension = _extensions.OfType<RouterSingBoxExtension>().FirstOrDefault();
        if (extension != null) await extension.HydrateRuntimeAsync(runtimeClient, ct);
    }

    private async Task<bool>
        TryApplyRuntimeAsync(SingBoxConfig candidate, SingBoxConfig applied, CancellationToken ct) {
        try {
            if (!await SingBoxRuntimeDiff.ApplyRuntimeInboundChangesAsync(candidate.Inbounds, applied.Inbounds,
                    runtimeClient.ReplaceInboundUsersAsync, ct)) return false;

            var appliedEndpoints = applied.Endpoints.ToDictionary(endpoint => endpoint.Tag, endpoint => endpoint);

            foreach (var endpoint in candidate.Endpoints) {
                if (endpoint is not WireGuardEndpointConfig wireGuard ||
                    appliedEndpoints.GetValueOrDefault(endpoint.Tag) is not WireGuardEndpointConfig previousWireGuard)
                    continue;
                if (PeersEqual(previousWireGuard.Peers, wireGuard.Peers)) continue;
                IReadOnlyList<WireGuardPeerDto> peers = [
                    .. wireGuard.Peers.Select(peer => new WireGuardPeerDto {
                        PublicKey = peer.PublicKey,
                        AllowedIps = peer.AllowedIps,
                        PersistentKeepaliveInterval = peer.PersistentKeepaliveInterval,
                        Address = peer.Address,
                        Port = peer.Port
                    })
                ];
                await runtimeClient.ReplaceEndpointPeersAsync(endpoint.Tag, peers, ct);
            }

            return true;
        }
        catch (Exception exception) when (!ct.IsCancellationRequested) {
            logger.LogWarning(exception, "Runtime-only configuration apply failed; falling back to restart");
            return false;
        }
    }

    private static bool PeersEqual(IReadOnlyList<WireGuardPeer> left, IReadOnlyList<WireGuardPeer> right) {
        return left.Count == right.Count && !left.Zip(right).Any(pair =>
            pair.First.PublicKey != pair.Second.PublicKey ||
            !pair.First.AllowedIps.SequenceEqual(pair.Second.AllowedIps) ||
            pair.First.PersistentKeepaliveInterval != pair.Second.PersistentKeepaliveInterval ||
            pair.First.Address != pair.Second.Address ||
            pair.First.Port != pair.Second.Port);
    }

    public override async Task StopAsync(CancellationToken cancellationToken) {
        await _lifetime.CancelAsync();
        globalConfigurationService.ConfigurationChanged -= OnConfigurationChanged;
        managedCertificateService.CertificatesChanged -= OnCertificatesChanged;
        if (meshService != null) meshService.MeshReady -= OnMeshReady;
        await _configurationGate.WaitAsync(CancellationToken.None);
        _configurationGate.Release();
        try { await base.StopAsync(cancellationToken); }
        finally { await _process.DisposeAsync(); }
    }

    public override void Dispose() {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _lifetime.Cancel();
        globalConfigurationService.ConfigurationChanged -= OnConfigurationChanged;
        managedCertificateService.CertificatesChanged -= OnCertificatesChanged;
        if (meshService != null) meshService.MeshReady -= OnMeshReady;
        try { base.Dispose(); }
        finally {
            _configurationGate.Wait();
            try { _process.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
            finally { _configurationGate.Release(); }
        }
    }

    internal sealed class RegenerationRequests {
        private readonly Channel<bool> _updates = Channel.CreateBounded<bool>(new BoundedChannelOptions(1) {
            SingleReader = true, FullMode = BoundedChannelFullMode.DropWrite
        });

        private int _force = 1;

        public ChannelReader<bool> Reader {
            get => _updates.Reader;
        }

        public bool ConsumeForce() {
            return Interlocked.Exchange(ref _force, 0) != 0;
        }

        public void Signal() {
            _updates.Writer.TryWrite(true);
        }

        public void RequestRegeneration() {
            Interlocked.Exchange(ref _force, 1);
            Signal();
        }
    }
}