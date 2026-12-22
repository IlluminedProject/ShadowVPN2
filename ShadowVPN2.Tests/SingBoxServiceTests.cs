using System.Reflection;
using System.Threading.Channels;
using Microsoft.Extensions.Logging.Abstractions;
using Raven.Client.Documents.Changes;
using ShadowVPN2.Data;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Proxy;
using ShadowVPN2.Entities.Routing;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class SingBoxServiceTests {
    [Fact]
    public async Task Changes_reconciles_after_initial_and_reconnect_watch_acknowledgements() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var changes = DispatchProxy.Create<IDatabaseChanges, ChangesProxy>();
        var connection = (ChangesProxy)changes;
        var applied = Channel.CreateUnbounded<(int Revision, bool Ready)>();
        var revision = 1;
        var observation = SingBoxService.ObserveChangesAsync(changes, () => {
            applied.Writer.TryWrite((Volatile.Read(ref revision), connection.WatchesReady));
            return Task.CompletedTask;
        }, null, NullLogger<SingBoxService>.Instance, TimeProvider.System, timeout.Token);
        try {
            await connection.RuleSetIndex.AcknowledgementRequested.Task.WaitAsync(timeout.Token);
            // The index was changed before its first watch was acknowledged. Raven does not replay it.
            Volatile.Write(ref revision, 2);
            connection.AcknowledgeWatches();
            Assert.Equal((2, true), await applied.Reader.ReadAsync(timeout.Token));

            connection.Disconnect();
            Volatile.Write(ref revision, 3);
            connection.Reconnect();
            await connection.RuleSetIndex.AcknowledgementRequested.Task.WaitAsync(timeout.Token);
            // A write in the gap between websocket reconnection and watch acknowledgement is also missed.
            Volatile.Write(ref revision, 4);
            connection.AcknowledgeWatches();
            Assert.Equal((4, true), await applied.Reader.ReadAsync(timeout.Token));

            Volatile.Write(ref revision, 5);
            connection.RuleSetIndex.Notify(new DocumentChange { Id = EntityRouterRuleSetIndex.DocumentId });
            Assert.Equal((5, true), await applied.Reader.ReadAsync(timeout.Token));
        }
        finally {
            await timeout.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => observation);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Changes_retries_readiness_failures_without_another_notification(bool failConnection) {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var changes = DispatchProxy.Create<IDatabaseChanges, ChangesProxy>();
        var connection = (ChangesProxy)changes;
        connection.AcknowledgeWatches();
        var failure = new IOException("temporary readiness failure");
        if (failConnection) connection.NextConnection = Task.FromException<IDatabaseChanges>(failure);
        else connection.RuleSetIndex.NextAcknowledgement = Task.FromException(failure);

        var clock = new ManualTimerProvider();
        var applied = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var observation = SingBoxService.ObserveChangesAsync(changes, () => {
            applied.TrySetResult();
            return Task.CompletedTask;
        }, null, NullLogger<SingBoxService>.Instance, clock, timeout.Token);
        try {
            await clock.TimerCreated.Task.WaitAsync(timeout.Token);
            Assert.False(applied.Task.IsCompleted);
            clock.Tick();
            await applied.Task.WaitAsync(timeout.Token);
        }
        finally {
            await timeout.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => observation);
        }
    }

    [Fact]
    public async Task Changes_does_not_retry_regeneration_failures_as_readiness_failures() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var changes = DispatchProxy.Create<IDatabaseChanges, ChangesProxy>();
        ((ChangesProxy)changes).AcknowledgeWatches();
        var failure = new IOException("regeneration failure");
        var observation = SingBoxService.ObserveChangesAsync(changes, () => Task.FromException(failure),
            null, NullLogger<SingBoxService>.Instance, TimeProvider.System, timeout.Token);

        Assert.Same(failure, await Assert.ThrowsAsync<IOException>(() => observation.WaitAsync(timeout.Token)));
    }

    [Fact]
    public async Task Stale_rule_set_refresh_runs_periodically_without_waiting_for_changes_readiness() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var changes = DispatchProxy.Create<IDatabaseChanges, ChangesProxy>();
        var connection = (ChangesProxy)changes;
        var clock = new ManualTimerProvider();
        var refreshed = Channel.CreateUnbounded<int>();
        var attempts = 0;
        var refreshFinished = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var observation = SingBoxService.ObserveChangesAsync(changes, () => Task.CompletedTask, async ct => {
            var attempt = Interlocked.Increment(ref attempts);
            refreshed.Writer.TryWrite(attempt);
            if (attempt == 1) {
                await refreshFinished.Task.WaitAsync(ct);
                throw new IOException("temporary rule-set source failure");
            }
        }, NullLogger<SingBoxService>.Instance, clock, timeout.Token);
        try {
            await connection.RuleSetIndex.AcknowledgementRequested.Task.WaitAsync(timeout.Token);
            // The index watch is still pending, but scheduled TTL scans must continue.
            Assert.Equal(TimeSpan.FromMinutes(15), clock.DueTime);
            Assert.Equal(TimeSpan.FromMinutes(15), clock.Period);
            clock.Tick();
            Assert.Equal(1, await refreshed.Reader.ReadAsync(timeout.Token));
            Assert.False(connection.WatchesReady);
            // A failed scan must not stop future refreshes.
            refreshFinished.SetResult();
            clock.Tick();
            Assert.Equal(2, await refreshed.Reader.ReadAsync(timeout.Token));
            Assert.False(connection.WatchesReady);
        }
        finally {
            await timeout.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => observation);
        }
    }

    private class ChangesProxy : DispatchProxy {
        private readonly Watch _clients = new();
        private readonly Watch _nodes = new();
        private readonly Watch _proxies = new();
        private bool _connected = true;
        private EventHandler? _connectionStatusChanged;

        public Watch RuleSetIndex { get; } = new();
        public Task<IDatabaseChanges>? NextConnection { get; set; }

        private Watch[] Watches {
            get => [_clients, _nodes, _proxies, RuleSetIndex];
        }

        public bool WatchesReady {
            get => Watches.All(watch => watch.Ready);
        }

        public void Disconnect() {
            _connected = false;
            foreach (var watch in Watches) watch.Reset();
            _connectionStatusChanged?.Invoke(this, EventArgs.Empty);
        }

        public void Reconnect() {
            _connected = true;
            _connectionStatusChanged?.Invoke(this, EventArgs.Empty);
        }

        public void AcknowledgeWatches() {
            foreach (var watch in Watches) watch.Acknowledge();
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) {
            return targetMethod?.Name switch {
                "ForDocumentsInCollection" when targetMethod.GetGenericArguments()[0] == typeof(EntityClient) =>
                    _clients,
                "ForDocumentsInCollection" when targetMethod.GetGenericArguments()[0] == typeof(EntityClusterNode) =>
                    _nodes,
                "ForDocumentsInCollection" when targetMethod.GetGenericArguments()[0] == typeof(EntityExternalProxy) =>
                    _proxies,
                "ForDocument" when args?[0] as string == EntityRouterRuleSetIndex.DocumentId => RuleSetIndex,
                "EnsureConnectedNow" when _connected => EnsureConnected(),
                "get_Connected" => _connected,
                "add_ConnectionStatusChanged" => AddHandler((EventHandler)args![0]!),
                "remove_ConnectionStatusChanged" => RemoveHandler((EventHandler)args![0]!),
                _ => throw new NotSupportedException(targetMethod?.Name)
            };
        }

        private Task<IDatabaseChanges> EnsureConnected() {
            var task = NextConnection;
            NextConnection = null;
            return task ?? Task.FromResult((IDatabaseChanges)this);
        }

        private object? AddHandler(EventHandler handler) {
            _connectionStatusChanged += handler;
            return null;
        }

        private object? RemoveHandler(EventHandler handler) {
            _connectionStatusChanged -= handler;
            return null;
        }
    }

    private sealed class Watch : IChangesObservable<DocumentChange>, IDisposable {
        private TaskCompletionSource _acknowledged = NewSignal();
        private IObserver<DocumentChange>? _observer;
        public TaskCompletionSource AcknowledgementRequested { get; private set; } = NewSignal();
        public Task? NextAcknowledgement { get; set; }

        public bool Ready {
            get => _acknowledged.Task.IsCompletedSuccessfully;
        }

        public IDisposable Subscribe(IObserver<DocumentChange> observer) {
            _observer = observer;
            return this;
        }

        public Task EnsureSubscribedNow() {
            var task = NextAcknowledgement ?? _acknowledged.Task;
            NextAcknowledgement = null;
            AcknowledgementRequested.TrySetResult();
            return task;
        }

        public void Dispose() {
            _observer = null;
        }

        public void Acknowledge() {
            _acknowledged.TrySetResult();
        }

        public void Reset() {
            _acknowledged.TrySetCanceled();
            _acknowledged = NewSignal();
            AcknowledgementRequested = NewSignal();
        }

        public void Notify(DocumentChange change) {
            _observer!.OnNext(change);
        }

        private static TaskCompletionSource NewSignal() {
            return new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }
    }

    private sealed class ManualTimerProvider : TimeProvider {
        private TimerCallback _callback = null!;
        private object? _state;
        public TaskCompletionSource TimerCreated { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TimeSpan DueTime { get; private set; }
        public TimeSpan Period { get; private set; }

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) {
            _callback = callback;
            _state = state;
            DueTime = dueTime;
            Period = period;
            TimerCreated.TrySetResult();
            return new ManualTimer();
        }

        public void Tick() {
            _callback(_state);
        }

        private sealed class ManualTimer : ITimer {
            public bool Change(TimeSpan dueTime, TimeSpan period) {
                throw new NotSupportedException();
            }

            public void Dispose() { }

            public ValueTask DisposeAsync() {
                return ValueTask.CompletedTask;
            }
        }
    }
}