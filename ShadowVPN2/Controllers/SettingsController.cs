using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ShadowVPN2.Contracts.Settings;
using ShadowVPN2.Data;
using ShadowVPN2.Entities;
using ShadowVPN2.Entities.Auth;
using ShadowVPN2.Infrastructure;
using ShadowVPN2.Infrastructure.Authentication;

namespace ShadowVPN2.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize(Policy = AppPermissions.Settings.View)]
public class SettingsController(SettingsService settingsService) : ControllerBase {
    [HttpGet("auth")]
    public async Task<AuthSettingsResponse> GetAuthSettings() {
        var config = await settingsService.GetConfigurationAsync();
        var oidc = config.Providers.OfType<OidcAuthProvider>().FirstOrDefault();
        var local = config.Providers.OfType<LocalAuthProvider>().FirstOrDefault();

        return new AuthSettingsResponse {
            EnableLocalLogin = local?.IsEnabled == true,
            SelfRegistrationEnabled = config.SelfRegistrationEnabled,
            EnableOidc = oidc?.IsEnabled == true,
            MainDomain = config.MainDomain,
            OidcSettings = oidc == null
                ? null
                : new OidcAuthSettings {
                    DisplayName = oidc.DisplayName,
                    Authority = oidc.Authority,
                    ClientId = oidc.ClientId,
                    ClientSecret = string.Empty,
                    DeviceFlowMode = oidc.DeviceFlowMode,
                    Scopes = oidc.Scopes
                }
        };
    }

    [HttpPost("auth")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public async Task SaveAuthSettings([FromBody] UpdateAuthSettingsRequest request) {
        await settingsService.SaveAuthSettingsAsync(request);
    }

    [HttpPost("auth/test-oidc")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public async Task<bool> TestOidcConnection([FromBody] string authority) {
        return await settingsService.TestOidcConnectionAsync(authority);
    }

    [HttpGet("public-site")]
    public async Task<PublicSiteSettingsResponse> GetPublicSite(CancellationToken cancellationToken) {
        var configuration = await settingsService.GetConfigurationAsync();
        return new PublicSiteSettingsResponse {
            Enabled = configuration.PublicSite.Enabled,
            SourceUrl = configuration.PublicSite.SourceUrl,
            PanelPath = configuration.PanelPath
        };
    }

    [HttpPost("public-site")]
    [Authorize(Policy = AppPermissions.Settings.Manage)]
    public async Task SavePublicSite([FromBody] UpdatePublicSiteSettingsRequest request,
        [FromServices] PublicSiteService publicSiteService, CancellationToken cancellationToken) {
        await publicSiteService.SaveAsync(new PublicSiteSettings {
            Enabled = request.Enabled, SourceUrl = request.SourceUrl, PanelPath = request.PanelPath
        }, cancellationToken);
    }
}