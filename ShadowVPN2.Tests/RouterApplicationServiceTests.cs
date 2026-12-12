using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Http;
using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Routing;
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

    private static RouterApplicationService CreateService(RecordingAuthorizationService authorization) {
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, "test")], "test"));
        var provider = new TestAuthenticationStateProvider(user);
        var context = new FrontendUserContext(provider, new HttpContextAccessor(), null!, authorization);
        return new RouterApplicationService(null!, null!, null!, null!, context);
    }

    private sealed class TestAuthenticationStateProvider(ClaimsPrincipal principal) : AuthenticationStateProvider {
        public override Task<AuthenticationState> GetAuthenticationStateAsync() {
            return Task.FromResult(new AuthenticationState(principal));
        }
    }

    private sealed class RecordingAuthorizationService : IAuthorizationService {
        public string? Policy { get; private set; }

        public Task<AuthorizationResult> AuthorizeAsync(ClaimsPrincipal user, object? resource,
            IEnumerable<IAuthorizationRequirement> requirements) {
            return Task.FromResult(AuthorizationResult.Failed());
        }

        public Task<AuthorizationResult> AuthorizeAsync(ClaimsPrincipal user, object? resource, string policyName) {
            Policy = policyName;
            return Task.FromResult(AuthorizationResult.Failed());
        }
    }
}