using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using ShadowVPN2.Infrastructure.Configurations;

namespace ShadowVPN2.Infrastructure.Authentication;

public sealed class TestModeTokenHandler(
    IOptionsMonitor<TestModeOptions> testMode,
    IOptionsMonitor<AuthenticationSchemeOptions> schemeOptions,
    ILoggerFactory logger,
    UrlEncoder encoder,
    UserManager<ApplicationUser> userManager,
    IUserClaimsPrincipalFactory<ApplicationUser> claimsFactory)
    : AuthenticationHandler<AuthenticationSchemeOptions>(schemeOptions, logger, encoder) {
    public const string SchemeName = "TestModeToken";
    public const string PolicyScheme = "TestModeOrIdentity";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync() {
        var options = testMode.CurrentValue;
        var authorization = Request.Headers.Authorization.ToString();
        var providedToken = authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
            ? authorization[7..].Trim()
            : Request.Path.StartsWithSegments("/api/node/hub") || Request.Path.StartsWithSegments("/api/devices/hub")
                ? Request.Query["access_token"].ToString()
                : string.Empty;
        if (string.IsNullOrEmpty(providedToken))
            return AuthenticateResult.NoResult();

        var provided = Encoding.UTF8.GetBytes(providedToken);
        var expected = Encoding.UTF8.GetBytes(options.AdminToken);
        if (provided.Length != expected.Length || !CryptographicOperations.FixedTimeEquals(provided, expected))
            return AuthenticateResult.Fail("Invalid test admin token");

        var user = await userManager.FindByEmailAsync(options.AdminEmail);
        if (user is null)
            return AuthenticateResult.Fail("Test administrator is unavailable");

        var principal = await claimsFactory.CreateAsync(user);
        return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
    }
}