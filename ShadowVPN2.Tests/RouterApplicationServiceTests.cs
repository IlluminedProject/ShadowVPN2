using System.Net;
using System.Reflection;
using System.Security.Claims;
using FluentValidation;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Raven.Client.Documents;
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
    [InlineData(typeof(TimeoutException))]
    public async Task Rule_set_index_read_failure_is_logged_and_translated_to_service_unavailable(Type failureType) {
        var failure = (Exception)Activator.CreateInstance(failureType, "internal storage details")!;
        var store = DispatchProxy.Create<IDocumentStore, IndexStoreProxy>();
        ((IndexStoreProxy)store).Failure = failure;
        var synchronizer = new RouterRuleSetSynchronizer(new RouterRuleSetStore(store), null!,
            NullLogger<RouterRuleSetSynchronizer>.Instance);
        var routerSettings = new RouterSettingsService(null!, null!, synchronizer);
        var authorization = new RecordingAuthorizationService(true);
        var logger = new IndexFailureLogger();
        var service = CreateService(authorization, routerSettings, logger);

        var exception = await Assert.ThrowsAsync<ApplicationServiceException>(() => service.GetRuleSetIndexAsync());

        Assert.Equal(AppPermissions.Settings.View, authorization.Policy);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, exception.StatusCode);
        Assert.Equal("Could not load the rule-set index", exception.Message);
        Assert.Same(failure, exception.InnerException);
        Assert.Same(failure, logger.Warning);
    }

    private static RouterApplicationService CreateService(RecordingAuthorizationService authorization,
        RouterSettingsService? routerSettings = null, ILogger<RouterApplicationService>? logger = null) {
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, "test")], "test"));
        var provider = new TestAuthenticationStateProvider(user);
        var context = new FrontendUserContext(provider, new HttpContextAccessor(), null!, authorization);
        return new RouterApplicationService(routerSettings!, null!, null!, null!, null!, context,
            logger ?? NullLogger<RouterApplicationService>.Instance);
    }

    private sealed class TestAuthenticationStateProvider(ClaimsPrincipal principal) : AuthenticationStateProvider {
        public override Task<AuthenticationState> GetAuthenticationStateAsync() {
            return Task.FromResult(new AuthenticationState(principal));
        }
    }

    private class IndexStoreProxy : DispatchProxy {
        public Exception Failure { get; set; } = null!;

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) {
            if (targetMethod?.Name == nameof(IDocumentStore.OpenAsyncSession)) {
                var session = Create<IAsyncDocumentSession, IndexSessionProxy>();
                ((IndexSessionProxy)session).Failure = Failure;
                return session;
            }

            throw new NotSupportedException(targetMethod?.Name);
        }
    }

    private class IndexSessionProxy : DispatchProxy {
        public Exception Failure { get; set; } = null!;

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) {
            if (targetMethod?.Name == "LoadAsync" &&
                targetMethod.GetGenericArguments()[0] == typeof(EntityRouterRuleSetIndex) &&
                args?[0] as string == EntityRouterRuleSetIndex.DocumentId)
                return Task.FromException<EntityRouterRuleSetIndex>(Failure);
            if (targetMethod?.Name == nameof(IDisposable.Dispose)) return null;
            throw new NotSupportedException(targetMethod?.Name);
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