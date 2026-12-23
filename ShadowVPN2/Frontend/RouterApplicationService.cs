using System.Net;
using System.Text.Json;
using System.Threading.Channels;
using FluentValidation;
using Raven.Client.Documents;
using Raven.Client.Documents.Changes;
using Raven.Client.Exceptions;
using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Entities.Routing;
using ShadowVPN2.Exceptions;
using ShadowVPN2.Infrastructure.Authentication;

namespace ShadowVPN2.Frontend;

public sealed class RouterApplicationService(
    RouterSettingsService routerSettingsService,
    NodeService nodeService,
    RouterRuntimeService routerRuntimeService,
    NodeWarpPoolService warpPoolService,
    ExternalProxyService externalProxyService,
    FrontendUserContext userContext,
    ILogger<RouterApplicationService> logger,
    IDocumentStore documentStore) : IRouterApplicationService {
    private static readonly TimeSpan RuleSetWatchTimeout = TimeSpan.FromSeconds(15);

    public async Task<RouterSettingsResponse> GetSettingsAsync(CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await routerSettingsService.GetAsync(cancellationToken);
    }

    public async Task SaveSettingsAsync(RouterSettingsRequest request,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try {
            await routerSettingsService.UpdateAsync(request, cancellationToken);
        }
        catch (ValidationException exception) {
            throw new ApplicationServiceException(HttpStatusCode.BadRequest, exception.Message, exception);
        }
        catch (AppException exception) {
            throw TranslateWarpException(exception);
        }
    }

    public async Task<JsonElement> GetRuleSetTagAsync(Guid sourceId, string tag,
        CancellationToken cancellationToken) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        try {
            return await routerSettingsService.GetRuleSetTagAsync(sourceId, tag, cancellationToken);
        }
        catch (AppException exception) {
            throw new ApplicationServiceException((HttpStatusCode)exception.StatusCode, exception.Message, exception);
        }
    }

    public async Task<RouterRuleSetIndexResponse> GetRuleSetIndexAsync(CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await ReadRuleSetIndexAsync(cancellationToken);
    }

    public async Task<IAsyncDisposable> SubscribeRuleSetIndexAsync(Func<RouterRuleSetIndexResponse, Task> onUpdate,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        var updates = Channel.CreateBounded<bool>(new BoundedChannelOptions(1) {
            SingleReader = true, FullMode = BoundedChannelFullMode.DropWrite
        });
        var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var token = lifetime.Token;
        IDatabaseChanges? changes = null;
        IDisposable? subscription = null;
        try {
            IChangesObservable<DocumentChange> watch;
            try {
                changes = documentStore.Changes();
                watch = changes.ForDocument(EntityRouterRuleSetIndex.DocumentId);
                subscription = watch.Subscribe(new ActionObserver<DocumentChange>(_ => updates.Writer.TryWrite(true)));
                changes.ConnectionStatusChanged += OnConnectionChanged;
            }
            catch (Exception exception) {
                throw WatchUnavailable(exception, token);
            }

            await EnsureWatchAsync(changes, watch, token);
            var index = await ReadRuleSetIndexAsync(token);
            token.ThrowIfCancellationRequested();
            await onUpdate(index);
            token.ThrowIfCancellationRequested();
            return new RuleSetIndexSubscription(lifetime, ObserveAsync(changes, watch, token));
        }
        catch {
            try { Unsubscribe(); }
            finally { lifetime.Dispose(); }

            throw;
        }

        void OnConnectionChanged(object? sender, EventArgs args) {
            if (changes?.Connected == true) updates.Writer.TryWrite(true);
        }

        void Unsubscribe() {
            updates.Writer.TryComplete();
            if (changes is not null) changes.ConnectionStatusChanged -= OnConnectionChanged;
            subscription?.Dispose();
        }

        async Task ObserveAsync(IDatabaseChanges connection, IChangesObservable<DocumentChange> watch,
            CancellationToken ct) {
            try {
                await foreach (var _ in updates.Reader.ReadAllAsync(ct)) {
                    try {
                        var index = await ReadNotificationAsync(connection, watch, ct);
                        ct.ThrowIfCancellationRequested();
                        await onUpdate(index);
                    }
                    catch (Exception exception) {
                        if (ct.IsCancellationRequested) return;
                        logger.LogWarning(exception, "Failed to publish router rule-set index update");
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
            finally {
                Unsubscribe();
            }
        }
    }

    public async Task<RouterRuleSetRefreshResponse> RefreshRuleSetsAsync(RouterRuleSetRefreshRequest request,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try {
            return await routerSettingsService.RefreshRuleSetsAsync(request, cancellationToken);
        }
        catch (AppException exception) {
            throw TranslateWarpException(exception);
        }
    }

    public async Task<IReadOnlyList<NodeResponse>> GetNodesAsync(CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await nodeService.GetNodeResponsesAsync(cancellationToken);
    }

    public async Task<RouterNodeStatus?> GetRuntimeStatusAsync(Guid nodeId,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await routerRuntimeService.GetStatusAsync(nodeId, cancellationToken);
    }

    public async Task<IReadOnlyList<NodeWarpNodeResponse>> GetWarpNodesAsync(
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await warpPoolService.GetNodeStatesAsync(cancellationToken);
    }

    public async Task UpdateNodeWarpSettingsAsync(Guid nodeId, NodeWarpSettings settings,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try {
            await warpPoolService.UpdateNodeSettingsAsync(nodeId, settings, cancellationToken);
        }
        catch (ValidationException exception) {
            throw TranslateValidationException(exception);
        }
        catch (AppException exception) {
            throw TranslateWarpException(exception);
        }
    }

    public async Task RescanNodeWarpAsync(Guid nodeId, CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try {
            await warpPoolService.RescanAsync(nodeId, cancellationToken);
        }
        catch (AppException exception) {
            throw TranslateWarpException(exception);
        }
    }

    public async Task<WarpAccountSummaryResponse> ImportNodeWarpAccountAsync(Guid nodeId,
        WarpAccountImportRequest request, CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try {
            return await warpPoolService.ImportAccountAsync(nodeId, request.Name, request.AccountJson,
                cancellationToken);
        }
        catch (AppException exception) {
            throw TranslateWarpException(exception);
        }
    }

    public async Task<IReadOnlyList<ExternalProxySummaryResponse>> GetExternalProxiesAsync(
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.View, cancellationToken);
        return await externalProxyService.ListAsync(cancellationToken);
    }

    public async Task<ExternalProxyPreviewResponse> PreviewExternalProxyAsync(ExternalProxyPreviewRequest request,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try { return externalProxyService.Preview(request); }
        catch (ArgumentException exception) {
            throw TranslateExternalProxyException(HttpStatusCode.BadRequest, exception);
        }
    }

    public async Task<ExternalProxySummaryResponse> ImportExternalProxyAsync(ExternalProxyImportRequest request,
        CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try { return await externalProxyService.ImportAsync(request, cancellationToken); }
        catch (ArgumentException exception) {
            throw TranslateExternalProxyException(HttpStatusCode.BadRequest, exception);
        }
    }

    public async Task<ExternalProxySummaryResponse> ReimportExternalProxyAsync(Guid id,
        ExternalProxyImportRequest request, CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try { return await externalProxyService.ReimportAsync(id, request, cancellationToken); }
        catch (ArgumentException exception) {
            throw TranslateExternalProxyException(HttpStatusCode.BadRequest, exception);
        }
        catch (KeyNotFoundException exception) {
            throw TranslateExternalProxyException(HttpStatusCode.NotFound, exception);
        }
    }

    public async Task DeleteExternalProxyAsync(Guid id, CancellationToken cancellationToken = default) {
        await userContext.RequirePolicyAsync(AppPermissions.Settings.Manage, cancellationToken);
        try { await externalProxyService.DeleteAsync(id, cancellationToken); }
        catch (KeyNotFoundException exception) {
            throw TranslateExternalProxyException(HttpStatusCode.NotFound, exception);
        }
        catch (InvalidOperationException exception) {
            throw TranslateExternalProxyException(HttpStatusCode.Conflict, exception);
        }
    }

    private async Task<RouterRuleSetIndexResponse> ReadRuleSetIndexAsync(CancellationToken cancellationToken) {
        try {
            return await routerSettingsService.GetRuleSetIndexAsync(cancellationToken);
        }
        catch (Exception exception) when (exception is RavenException or IOException or HttpRequestException or
                                              TimeoutException or OperationCanceledException) {
            cancellationToken.ThrowIfCancellationRequested();
            logger.LogWarning(exception, "Failed to read router rule-set index");
            throw new ApplicationServiceException(HttpStatusCode.ServiceUnavailable,
                "Could not load the rule-set index", exception);
        }
    }

    private async Task EnsureWatchAsync(IDatabaseChanges changes, IChangesObservable<DocumentChange> watch,
        CancellationToken cancellationToken) {
        try {
            await changes.EnsureConnectedNow().WaitAsync(RuleSetWatchTimeout, cancellationToken);
            await watch.EnsureSubscribedNow().WaitAsync(RuleSetWatchTimeout, cancellationToken);
        }
        catch (Exception exception) {
            throw WatchUnavailable(exception, cancellationToken);
        }
    }

    private ApplicationServiceException WatchUnavailable(Exception exception, CancellationToken cancellationToken) {
        cancellationToken.ThrowIfCancellationRequested();
        logger.LogWarning(exception, "Failed to establish router rule-set index watch");
        return new ApplicationServiceException(HttpStatusCode.ServiceUnavailable,
            "Could not subscribe to the rule-set index", exception);
    }

    private async Task<RouterRuleSetIndexResponse> ReadNotificationAsync(IDatabaseChanges changes,
        IChangesObservable<DocumentChange> watch, CancellationToken cancellationToken) {
        var retryDelayMs = 250;
        while (true) {
            cancellationToken.ThrowIfCancellationRequested();
            try {
                await EnsureWatchAsync(changes, watch, cancellationToken);
                return await ReadRuleSetIndexAsync(cancellationToken);
            }
            catch (ApplicationServiceException exception) when (exception.StatusCode ==
                                                                HttpStatusCode.ServiceUnavailable) {
                // Keep this refresh pending even if Raven sends no more notifications.
                await Task.Delay(retryDelayMs, cancellationToken);
                retryDelayMs = Math.Min(retryDelayMs * 2, 4000);
            }
        }
    }

    private static ApplicationServiceException TranslateExternalProxyException(HttpStatusCode statusCode,
        Exception exception) {
        return new ApplicationServiceException(statusCode, exception.Message, exception);
    }

    internal static ApplicationServiceException TranslateValidationException(ValidationException exception) {
        return new ApplicationServiceException(HttpStatusCode.BadRequest, "The WARP node settings are invalid.",
            exception);
    }

    internal static ApplicationServiceException TranslateWarpException(AppException exception) {
        var statusCode = (HttpStatusCode)exception.StatusCode;
        var message = exception.StatusCode >= StatusCodes.Status500InternalServerError
            ? "An internal server error occurred."
            : exception.Message;
        return new ApplicationServiceException(statusCode, message, exception);
    }

    private sealed class RuleSetIndexSubscription(CancellationTokenSource lifetime, Task observation)
        : IAsyncDisposable {
        private int _disposed;

        public async ValueTask DisposeAsync() {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try {
                await lifetime.CancelAsync();
                await observation;
            }
            finally {
                lifetime.Dispose();
            }
        }
    }
}