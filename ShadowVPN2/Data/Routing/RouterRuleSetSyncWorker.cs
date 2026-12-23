using System.Threading.Channels;
using Microsoft.Extensions.Options;
using Raven.Client.Documents;
using Raven.Client.Documents.Changes;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Infrastructure.Authentication;
using ShadowVPN2.Infrastructure.Configurations;

namespace ShadowVPN2.Data.Routing;

public sealed class RouterRuleSetSyncWorker(
    IDocumentStore documentStore,
    RouterRuleSetSynchronizer synchronizer,
    IOptions<LocalConfiguration> localConfiguration,
    ILogger<RouterRuleSetSyncWorker> logger) : BackgroundService {
    private static readonly TimeSpan PollInterval = TimeSpan.FromMinutes(5);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        while (!stoppingToken.IsCancellationRequested) {
            try {
                await WatchAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) {
                return;
            }
            catch (Exception exception) {
                logger.LogError(exception, "Rule-set synchronization cycle failed");
                try {
                    await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) {
                    return;
                }
            }
        }
    }

    private async Task WatchAsync(CancellationToken stoppingToken) {
        var changes = documentStore.Changes();
        var wakeups = Channel.CreateBounded<bool>(new BoundedChannelOptions(1) {
            SingleReader = true, FullMode = BoundedChannelFullMode.DropWrite
        });
        var observer = new ActionObserver<DocumentChange>(_ => Wake(), error => wakeups.Writer.TryComplete(error));
        var configuration = changes.ForDocument(EntityGlobalConfiguration.ConfigurationDocumentId);
        var index = changes.ForDocument(EntityRouterRuleSetIndex.DocumentId);
        using var configurationSubscription = configuration.Subscribe(observer);
        using var indexSubscription = index.Subscribe(observer);

        void Wake() {
            wakeups.Writer.TryWrite(true);
        }

        void OnConnectionChanged(object? sender, EventArgs args) {
            Wake();
        }

        changes.ConnectionStatusChanged += OnConnectionChanged;
        try {
            // Start immediately, then reconcile again after the subscriptions are established.
            var ready = EnsureSubscribedAsync();
            while (!stoppingToken.IsCancellationRequested) {
                while (wakeups.Reader.TryRead(out _)) { }

                var next = await synchronizer.ReconcileAsync(localConfiguration.Value.NodeId,
                    RouterSingBoxExtension.RuleSetDirectory, stoppingToken);
                if (ready.IsCompleted) await ready;
                var delay = next is { } deadline
                    ? deadline - DateTimeOffset.UtcNow
                    : PollInterval;
                delay = delay < TimeSpan.FromMilliseconds(100) ? TimeSpan.FromMilliseconds(100) : delay;
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                timeout.CancelAfter(delay < PollInterval ? delay : PollInterval);
                try {
                    if (!await wakeups.Reader.WaitToReadAsync(timeout.Token)) return;
                }
                catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested) { }
            }
        }
        finally {
            changes.ConnectionStatusChanged -= OnConnectionChanged;
        }

        async Task EnsureSubscribedAsync() {
            try {
                await Task.WhenAll(configuration.EnsureSubscribedNow(), index.EnsureSubscribedNow())
                    .WaitAsync(stoppingToken);
            }
            finally {
                Wake();
            }
        }
    }
}