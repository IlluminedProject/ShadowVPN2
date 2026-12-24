using System.Net;
using System.Net.WebSockets;
using System.Reflection;
using System.Security.Claims;
using System.Threading.Channels;
using FluentValidation;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Raven.Client.Documents;
using Raven.Client.Documents.Changes;
using Raven.Client.Documents.Session;
using Raven.Client.Exceptions;
using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Exceptions;
using ShadowVPN2.Frontend;
using ShadowVPN2.Infrastructure.Authentication;
using Xunit;

namespace ShadowVPN2.Tests;

public sealed class RouterApplicationServiceTests {
    [Fact]
    public async Task Reading_external_proxy_secrets_requires_view_secrets() {
        var authorization = new RecordingAuthorizationService();
        var service = CreateService(authorization);

        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() =>
            service.GetExternalProxySecretAsync(Guid.NewGuid()));

        Assert.Equal(HttpStatusCode.Forbidden, exception.StatusCode);
        Assert.Equal(AppPermissions.Settings.ViewSecrets, authorization.Policy);
    }

    [Fact]
    public async Task Reading_router_settings_requires_settings_view() {
        var authorization = new RecordingAuthorizationService();
        var service = CreateService(authorization);

        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() => service.GetSettingsAsync());

        Assert.Equal(HttpStatusCode.Forbidden, exception.StatusCode);
        Assert.Equal(AppPermissions.Settings.View, authorization.Policy);
    }

    [Fact]
    public async Task Saving_router_settings_requires_settings_manage() {
        var authorization = new RecordingAuthorizationService();
        var service = CreateService(authorization);

        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() =>
            service.SaveSettingsAsync(new RouterSettingsRequest()));

        Assert.Equal(HttpStatusCode.Forbidden, exception.StatusCode);
        Assert.Equal(AppPermissions.Settings.Manage, authorization.Policy);
    }

    [Fact]
    public async Task View_policy_does_not_grant_manage_permission() {
        var authorization = new RecordingAuthorizationService();
        var service = CreateService(authorization);

        await Assert.ThrowsAsync<ApplicationServiceException>(() =>
            service.SaveSettingsAsync(new RouterSettingsRequest()));

        Assert.Equal(AppPermissions.Settings.Manage, authorization.Policy);
    }

    [Fact]
    public async Task Reading_warp_nodes_requires_settings_view() {
        var authorization = new RecordingAuthorizationService();
        var service = CreateService(authorization);

        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() => service.GetWarpNodesAsync());

        Assert.Equal(HttpStatusCode.Forbidden, exception.StatusCode);
        Assert.Equal(AppPermissions.Settings.View, authorization.Policy);
    }

    [Fact]
    public async Task Updating_warp_node_settings_requires_settings_manage() {
        var authorization = new RecordingAuthorizationService();
        var service = CreateService(authorization);

        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() =>
            service.UpdateNodeWarpSettingsAsync(Guid.NewGuid(), new NodeWarpSettings()));

        Assert.Equal(HttpStatusCode.Forbidden, exception.StatusCode);
        Assert.Equal(AppPermissions.Settings.Manage, authorization.Policy);
    }

    [Fact]
    public async Task Rescanning_warp_node_requires_settings_manage() {
        var authorization = new RecordingAuthorizationService();
        var service = CreateService(authorization);

        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() =>
            service.RescanNodeWarpAsync(Guid.NewGuid()));

        Assert.Equal(HttpStatusCode.Forbidden, exception.StatusCode);
        Assert.Equal(AppPermissions.Settings.Manage, authorization.Policy);
    }

    [Fact]
    public async Task Importing_warp_account_requires_settings_manage() {
        var authorization = new RecordingAuthorizationService();
        var service = CreateService(authorization);

        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() =>
            service.ImportNodeWarpAccountAsync(Guid.NewGuid(), new WarpAccountImportRequest("test", "{}")));

        Assert.Equal(HttpStatusCode.Forbidden, exception.StatusCode);
        Assert.Equal(AppPermissions.Settings.Manage, authorization.Policy);
    }

    [Fact]
    public void Validation_exception_maps_to_bad_request() {
        var exception = RouterApplicationService.TranslateValidationException(new ValidationException("invalid"));
        Assert.Equal(HttpStatusCode.BadRequest, exception.StatusCode);
        Assert.Equal("The WARP node settings are invalid.", exception.Message);
    }

    [Theory]
    [InlineData(StatusCodes.Status404NotFound, "client-visible details")]
    [InlineData(StatusCodes.Status500InternalServerError, "An internal server error occurred.")]
    public void App_exception_preserves_status_and_sanitizes_server_message(int status, string expectedMessage) {
        var exception = RouterApplicationService.TranslateWarpException(new AppException(status,
            status == StatusCodes.Status404NotFound ? "client-visible details" : "secret internal details"));
        Assert.Equal((HttpStatusCode)status, exception.StatusCode);
        Assert.Equal(expectedMessage, exception.Message);
    }

    [Theory]
    [InlineData(typeof(RavenException))]
    [InlineData(typeof(IOException))]
    [InlineData(typeof(HttpRequestException))]
    [InlineData(typeof(TimeoutException))]
    [InlineData(typeof(OperationCanceledException))]
    public async Task Rule_set_index_read_failure_is_logged_and_translated_to_service_unavailable(Type failureType) {
        var failure = (Exception)Activator.CreateInstance(failureType, "internal storage details")!;
        var store = DispatchProxy.Create<IDocumentStore, IndexStoreProxy>();
        ((IndexStoreProxy)store).ReadIndex = _ => Task.FromException<EntityRouterRuleSetIndex>(failure);
        var authorization = new RecordingAuthorizationService(true);
        var logger = new IndexFailureLogger();
        var service = CreateIndexService(store, authorization, logger);

        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() => service.GetRuleSetIndexAsync());

        Assert.Equal(AppPermissions.Settings.View, authorization.Policy);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, exception.StatusCode);
        Assert.Equal("Could not load the rule-set index", exception.Message);
        Assert.Same(failure, exception.InnerException);
        Assert.Same(failure, logger.Warning);
    }

    [Fact]
    public async Task Subscribing_to_rule_set_index_requires_settings_view() {
        var authorization = new RecordingAuthorizationService();
        var service = CreateService(authorization);

        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() =>
            service.SubscribeRuleSetIndexAsync(_ => Task.CompletedTask));

        Assert.Equal(HttpStatusCode.Forbidden, exception.StatusCode);
        Assert.Equal(AppPermissions.Settings.View, authorization.Policy);
    }

    [Theory]
    [InlineData(true, typeof(WebSocketException))]
    [InlineData(false, typeof(TimeoutException))]
    [InlineData(false, typeof(OperationCanceledException))]
    public async Task Failed_watch_startup_is_translated_and_unsubscribed(bool failConnection, Type failureType) {
        var failure = (Exception)Activator.CreateInstance(failureType, "internal Raven details")!;
        var store = CreateWatchedStore(out var changes);
        if (failConnection) changes.Connection = Task.FromException<IDatabaseChanges>(failure);
        else changes.Watch.Acknowledgement = Task.FromException(failure);
        var logger = new IndexFailureLogger();
        var service = CreateIndexService(store, logger: logger);

        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() =>
            service.SubscribeRuleSetIndexAsync(_ => throw new InvalidOperationException("Unexpected index update")));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, exception.StatusCode);
        Assert.Equal("Could not subscribe to the rule-set index", exception.Message);
        Assert.Same(failure, exception.InnerException);
        Assert.Same(failure, logger.Warning);
        Assert.False(changes.HasConnectionListener);
        Assert.False(changes.Watch.HasSubscriber);
    }

    [Fact]
    public async Task Caller_cancellation_during_watch_acknowledgement_unsubscribes() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var caller = new CancellationTokenSource();
        var store = CreateWatchedStore(out var changes);
        changes.Watch.Acknowledgement =
            new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously).Task;
        var service = CreateIndexService(store);
        var starting = service.SubscribeRuleSetIndexAsync(
            _ => throw new InvalidOperationException("Unexpected index update"), caller.Token);

        await changes.Watch.AcknowledgementRequested.Task.WaitAsync(timeout.Token);
        await caller.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => {
            await starting.WaitAsync(TimeSpan.FromSeconds(5));
        });
        Assert.False(changes.HasConnectionListener);
        Assert.False(changes.Watch.HasSubscriber);
    }

    [Fact]
    public async Task Notification_read_is_retried_until_the_latest_index_is_delivered_without_another_event() {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var store = CreateWatchedStore(out var changes);
        var proxy = (IndexStoreProxy)store;
        proxy.ReadIndex = _ => Task.FromResult(IndexWithTag("initial"));
        var service = CreateIndexService(store);
        var updates = Channel.CreateUnbounded<RouterRuleSetIndexResponse>();
        await using var subscription = await service.SubscribeRuleSetIndexAsync(index => {
            updates.Writer.TryWrite(index);
            return Task.CompletedTask;
        }, timeout.Token);
        Assert.Equal("initial", Assert.Single((await updates.Reader.ReadAsync(timeout.Token)).Artifacts).Tag);

        var attempts = 0;
        proxy.ReadIndex = _ => ++attempts switch {
            1 => Task.FromException<EntityRouterRuleSetIndex>(new IOException("Temporary storage failure")),
            2 => Task.FromException<EntityRouterRuleSetIndex>(new OperationCanceledException("Raven request canceled")),
            _ => Task.FromResult(IndexWithTag("latest"))
        };
        changes.Watch.Notify();

        var latest = await updates.Reader.ReadAsync(timeout.Token);
        Assert.Equal("latest", Assert.Single(latest.Artifacts).Tag);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Ending_the_subscription_cancels_a_pending_notification_read(bool cancelCaller) {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var caller = new CancellationTokenSource();
        var store = CreateWatchedStore(out var changes);
        var service = CreateIndexService(store);
        var updates = 0;
        await using var subscription = await service.SubscribeRuleSetIndexAsync(_ => {
            Interlocked.Increment(ref updates);
            return Task.CompletedTask;
        }, caller.Token);
        var reading = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        ((IndexStoreProxy)store).ReadIndex = async token => {
            using var readLifetime = CancellationTokenSource.CreateLinkedTokenSource(token, timeout.Token);
            reading.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, readLifetime.Token);
            throw new InvalidOperationException("Unexpected read completion");
        };
        changes.Watch.Notify();
        await reading.Task.WaitAsync(timeout.Token);

        if (cancelCaller) await caller.CancelAsync();
        else await subscription.DisposeAsync().AsTask().WaitAsync(timeout.Token);

        await changes.Watch.Unsubscribed.Task.WaitAsync(timeout.Token);
        Assert.Equal(1, Volatile.Read(ref updates));
        Assert.False(changes.HasConnectionListener);
    }

    [Fact]
    public async Task Queueing_rule_set_refresh_requires_settings_manage() {
        var authorization = new RecordingAuthorizationService();
        var service = CreateService(authorization);

        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() =>
            service.RefreshRuleSetsAsync(new RouterRuleSetRefreshRequest()));

        Assert.Equal(HttpStatusCode.Forbidden, exception.StatusCode);
        Assert.Equal(AppPermissions.Settings.Manage, authorization.Policy);
    }

    private static RouterApplicationService CreateIndexService(IDocumentStore store,
        RecordingAuthorizationService? authorization = null, ILogger<RouterApplicationService>? logger = null) {
        var synchronizer = new RouterRuleSetSynchronizer(new RouterRuleSetStore(store), null!,
            NullLogger<RouterRuleSetSynchronizer>.Instance);
        return CreateService(authorization ?? new RecordingAuthorizationService(true),
            new RouterSettingsService(null!, null!, synchronizer), logger, store);
    }

    private static IDocumentStore CreateWatchedStore(out IndexChangesProxy changes) {
        var store = DispatchProxy.Create<IDocumentStore, IndexStoreProxy>();
        var connection = DispatchProxy.Create<IDatabaseChanges, IndexChangesProxy>();
        ((IndexStoreProxy)store).Changes = connection;
        changes = (IndexChangesProxy)connection;
        return store;
    }

    private static EntityRouterRuleSetIndex IndexWithTag(string tag) {
        return new EntityRouterRuleSetIndex {
            Artifacts = [new RouterRuleSetArtifact { Tag = tag }]
        };
    }

    private static RouterApplicationService CreateService(RecordingAuthorizationService authorization,
        RouterSettingsService? routerSettings = null, ILogger<RouterApplicationService>? logger = null,
        IDocumentStore? store = null) {
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, "test")], "test"));
        var provider = new TestAuthenticationStateProvider(user);
        var context = new FrontendUserContext(provider, new HttpContextAccessor(), null!, authorization);
        return new RouterApplicationService(routerSettings!, null!, null!, null!, context,
            logger ?? NullLogger<RouterApplicationService>.Instance, store!);
    }

    private sealed class TestAuthenticationStateProvider(ClaimsPrincipal principal) : AuthenticationStateProvider {
        public override Task<AuthenticationState> GetAuthenticationStateAsync() {
            return Task.FromResult(new AuthenticationState(principal));
        }
    }

    private class IndexStoreProxy : DispatchProxy {
        public IDatabaseChanges? Changes { get; set; }

        public Func<CancellationToken, Task<EntityRouterRuleSetIndex>> ReadIndex { get; set; } =
            _ => Task.FromResult(new EntityRouterRuleSetIndex());

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) {
            if (targetMethod?.Name == nameof(IDocumentStore.Changes)) return Changes;
            if (targetMethod?.Name == nameof(IDocumentStore.OpenAsyncSession)) {
                var session = Create<IAsyncDocumentSession, IndexSessionProxy>();
                ((IndexSessionProxy)session).ReadIndex = ReadIndex;
                return session;
            }

            throw new NotSupportedException(targetMethod?.Name);
        }
    }

    private class IndexSessionProxy : DispatchProxy {
        public Func<CancellationToken, Task<EntityRouterRuleSetIndex>> ReadIndex { get; set; } = null!;

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) {
            if (targetMethod?.Name == "LoadAsync" &&
                targetMethod.GetGenericArguments()[0] == typeof(EntityRouterRuleSetIndex) &&
                args?[0] as string == EntityRouterRuleSetIndex.DocumentId)
                return ReadIndex((CancellationToken)args[1]!);
            if (targetMethod?.Name == nameof(IDisposable.Dispose)) return null;
            throw new NotSupportedException(targetMethod?.Name);
        }
    }

    private class IndexChangesProxy : DispatchProxy {
        private EventHandler? _connectionStatusChanged;
        public IndexWatch Watch { get; } = new();
        public Task<IDatabaseChanges>? Connection { get; set; }

        public bool HasConnectionListener {
            get => _connectionStatusChanged is not null;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) {
            switch (targetMethod?.Name) {
                case "ForDocument" when args is [string id] && id == EntityRouterRuleSetIndex.DocumentId:
                    return Watch;
                case "EnsureConnectedNow":
                    return Connection ?? Task.FromResult((IDatabaseChanges)this);
                case "add_ConnectionStatusChanged":
                    _connectionStatusChanged += (EventHandler)args![0]!;
                    return null;
                case "remove_ConnectionStatusChanged":
                    _connectionStatusChanged -= (EventHandler)args![0]!;
                    return null;
                default:
                    throw new NotSupportedException(targetMethod?.Name);
            }
        }
    }

    private sealed class IndexWatch : IChangesObservable<DocumentChange>, IDisposable {
        private IObserver<DocumentChange>? _observer;
        public Task Acknowledgement { get; set; } = Task.CompletedTask;

        public TaskCompletionSource AcknowledgementRequested { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Unsubscribed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public bool HasSubscriber {
            get => _observer is not null;
        }

        public IDisposable Subscribe(IObserver<DocumentChange> observer) {
            _observer = observer;
            return this;
        }

        public Task EnsureSubscribedNow() {
            AcknowledgementRequested.TrySetResult();
            return Acknowledgement;
        }

        public void Dispose() {
            _observer = null;
            Unsubscribed.TrySetResult();
        }

        public void Notify() {
            _observer?.OnNext(new DocumentChange());
        }
    }

    private sealed class IndexFailureLogger : ILogger<RouterApplicationService> {
        public Exception? Warning { get; private set; }

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull {
            return null;
        }

        public bool IsEnabled(LogLevel logLevel) {
            return true;
        }

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) {
            if (logLevel == LogLevel.Warning) Warning = exception;
        }
    }

    private sealed class RecordingAuthorizationService(bool allow = false) : IAuthorizationService {
        public string? Policy { get; private set; }

        public Task<AuthorizationResult> AuthorizeAsync(ClaimsPrincipal user, object? resource,
            IEnumerable<IAuthorizationRequirement> requirements) {
            return Task.FromResult(AuthorizationResult.Failed());
        }

        public Task<AuthorizationResult> AuthorizeAsync(ClaimsPrincipal user, object? resource, string policyName) {
            Policy = policyName;
            return Task.FromResult(allow && policyName == AppPermissions.Settings.View
                ? AuthorizationResult.Success()
                : AuthorizationResult.Failed());
        }
    }
}