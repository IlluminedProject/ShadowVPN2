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
        var generation = 1L;
        var readGenerations = Channel.CreateUnbounded<long>();
        var observation = SingBoxService.ObserveChangesAsync(changes, _ => {
            applied.Writer.TryWrite((Volatile.Read(ref revision), connection.WatchesReady));
            return Task.FromResult(true);
        }, _ => {
            var observed = Volatile.Read(ref generation);
            readGenerations.Writer.TryWrite(observed);
            return Task.FromResult(observed);
        }, NullLogger<SingBoxService>.Instance, TimeProvider.System, timeout.Token);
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

            Assert.Equal(1L, await readGenerations.Reader.ReadAsync(timeout.Token));
            Assert.Equal(1L, await readGenerations.Reader.ReadAsync(timeout.Token));
            Volatile.Write(ref revision, 5);
            connection.RuleSetIndex.Notify(new DocumentChange { Id = EntityRouterRuleSetIndex.DocumentId });
            Assert.Equal(1L, await readGenerations.Reader.ReadAsync(timeout.Token));

            Volatile.Write(ref revision, 6);
            Volatile.Write(ref generation, 2);
            connection.RuleSetIndex.Notify(new DocumentChange { Id = EntityRouterRuleSetIndex.DocumentId });
            Assert.Equal((6, true), await applied.Reader.ReadAsync(timeout.Token));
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
        var observation = SingBoxService.ObserveChangesAsync(changes, _ => {
            applied.TrySetResult();
            return Task.FromResult(true);
        }, _ => Task.FromResult(0L), NullLogger<SingBoxService>.Instance, clock, timeout.Token);
        try {
            var retry = await clock.Timers.ReadAsync(timeout.Token);
            Assert.False(applied.Task.IsCompleted);
            retry.Tick();
            await applied.Task.WaitAsync(timeout.Token);
        }
        finally {
            await timeout.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => observation);
        }
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task Changes_retries_incomplete_regeneration_until_the_generation_is_applied(
        bool throws, bool generationChanged) {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var changes = DispatchProxy.Create<IDatabaseChanges, ChangesProxy>();
        var connection = (ChangesProxy)changes;
        connection.AcknowledgeWatches();
        var clock = new ManualTimerProvider();
        var applied = Channel.CreateUnbounded<long>();
        var reads = Channel.CreateUnbounded<long>();
        var generation = 1L;
        var attempts = 0;
        var notification = new DocumentChange { Id = EntityRouterRuleSetIndex.DocumentId };
        var observation = SingBoxService.ObserveChangesAsync(changes, _ => {
            if (++attempts is 2 or 3) {
                if (throws) throw new IOException("temporary regeneration failure");
                return Task.FromResult(false);
            }

            applied.Writer.TryWrite(Volatile.Read(ref generation));
            return Task.FromResult(true);
        }, _ => {
            var current = Volatile.Read(ref generation);
            reads.Writer.TryWrite(current);
            return Task.FromResult(current);
        }, NullLogger<SingBoxService>.Instance, clock, timeout.Token);
        try {
            Assert.Equal(1L, await applied.Reader.ReadAsync(timeout.Token));
            Assert.Equal(1L, await reads.Reader.ReadAsync(timeout.Token));
            var retryGeneration = generationChanged ? 2L : 1L;
            if (generationChanged) {
                Volatile.Write(ref generation, retryGeneration);
                connection.RuleSetIndex.Notify(notification);
            }
            else connection.Clients.Notify(new DocumentChange());

            for (var i = 0; i < 2; i++) {
                Assert.Equal(retryGeneration, await reads.Reader.ReadAsync(timeout.Token));
                var retry = await clock.Timers.ReadAsync(timeout.Token);
                Assert.Equal(TimeSpan.FromSeconds(1 << i), retry.DueTime);
                Assert.False(applied.Reader.TryRead(out _));
                retry.Tick();
            }

            Assert.Equal(retryGeneration, await applied.Reader.ReadAsync(timeout.Token));
            Assert.Equal(retryGeneration, await reads.Reader.ReadAsync(timeout.Token));

            connection.RuleSetIndex.Notify(notification);
            Assert.Equal(retryGeneration, await reads.Reader.ReadAsync(timeout.Token));
            // A watch acknowledgement after the metadata-only event proves that the loop consumed it.
            connection.Disconnect();
            connection.Reconnect();
            await connection.RuleSetIndex.AcknowledgementRequested.Task.WaitAsync(timeout.Token);
            Assert.False(applied.Reader.TryRead(out _));
        }
        finally {
            await timeout.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => observation);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Regeneration_backoff_is_capped_and_resets_on_new_changes_and_success(bool indexChange) {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var changes = DispatchProxy.Create<IDatabaseChanges, ChangesProxy>();
        var connection = (ChangesProxy)changes;
        connection.AcknowledgeWatches();
        var requests = new SingBoxService.RegenerationRequests();
        var clock = new ManualTimerProvider();
        var applied = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var generation = 1L;
        var canApply = false;
        var observation = SingBoxService.ObserveChangesAsync(changes, _ => {
                if (!Volatile.Read(ref canApply)) return Task.FromResult(false);
                applied.TrySetResult();
                return Task.FromResult(true);
            }, _ => Task.FromResult(Volatile.Read(ref generation)), NullLogger<SingBoxService>.Instance, clock,
            timeout.Token,
            requests);
        try {
            foreach (var seconds in new[] { 1, 2, 4, 8, 16, 30 })
                (await ReadRetryAsync(seconds)).Tick();
            await ReadRetryAsync(30);

            // A fresh event interrupts the pending 30-second wait without ticking its timer.
            if (indexChange) {
                Interlocked.Increment(ref generation);
                connection.RuleSetIndex.Notify(new DocumentChange { Id = EntityRouterRuleSetIndex.DocumentId });
            }
            else requests.RequestRegeneration();

            var retry = await ReadRetryAsync(1);
            Volatile.Write(ref canApply, true);
            retry.Tick();
            await applied.Task.WaitAsync(timeout.Token);

            Volatile.Write(ref canApply, false);
            requests.RequestRegeneration();
            await ReadRetryAsync(1);
        }
        finally {
            await timeout.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => observation);
        }

        async Task<ManualTimerProvider.ManualTimer> ReadRetryAsync(int seconds) {
            var timer = await clock.Timers.ReadAsync(timeout.Token);
            Assert.Equal(TimeSpan.FromSeconds(seconds), timer.DueTime);
            return timer;
        }
    }

    [Fact]
    public async Task Changes_cancels_regeneration_when_observation_stops() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var stopping = new CancellationTokenSource();
        var changes = DispatchProxy.Create<IDatabaseChanges, ChangesProxy>();
        ((ChangesProxy)changes).AcknowledgeWatches();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var observation = SingBoxService.ObserveChangesAsync(changes, async ct => {
            started.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            return true;
        }, _ => Task.FromResult(0L), NullLogger<SingBoxService>.Instance, TimeProvider.System, stopping.Token);
        try {
            await started.Task.WaitAsync(timeout.Token);
        }
        finally {
            await stopping.CancelAsync();
        }

        var cancelled =
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => observation.WaitAsync(timeout.Token));
        Assert.Equal(stopping.Token, cancelled.CancellationToken);
    }

    private class ChangesProxy : DispatchProxy {
        private readonly Watch _nodes = new();
        private readonly Watch _proxies = new();
        private bool _connected = true;
        private EventHandler? _connectionStatusChanged;

        public Watch Clients { get; } = new();
        public Watch RuleSetIndex { get; } = new();
        public Task<IDatabaseChanges>? NextConnection { get; set; }

        private Watch[] Watches {
            get => [Clients, _nodes, _proxies, RuleSetIndex];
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
                    Clients,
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
        private readonly Channel<ManualTimer> _timers = Channel.CreateUnbounded<ManualTimer>();

        public ChannelReader<ManualTimer> Timers {
            get => _timers.Reader;
        }

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) {
            var timer = new ManualTimer(callback, state, dueTime);
            _timers.Writer.TryWrite(timer);
            return timer;
        }

        public sealed class ManualTimer(TimerCallback callback, object? state, TimeSpan dueTime) : ITimer {
            public TimeSpan DueTime {
                get => dueTime;
            }

            public bool Change(TimeSpan dueTime, TimeSpan period) {
                throw new NotSupportedException();
            }

            public void Dispose() { }

            public ValueTask DisposeAsync() {
                return ValueTask.CompletedTask;
            }

            public void Tick() {
                callback(state);
            }
        }
    }
}