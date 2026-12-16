using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Raven.Client.Documents;
using Raven.Client.Documents.Operations.Identities;
using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Infrastructure.Extensions;
using ShadowVPN2.Data;
using ShadowVPN2.Infrastructure.Authentication;
using ShadowVPN2.Infrastructure.Extensions;

namespace ShadowVPN2.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthController(
    SetupService setupService,
    IAuthApplicationService authApplicationService,
    SignInManager<ApplicationUser> signInManager,
    UserManager<ApplicationUser> userManager,
    SettingsService settingsService,
    IDocumentStore documentStore,
    ILogger<AuthController> logger) : ControllerBase {
    [HttpGet("options")]
    [AllowAnonymous]
    public async Task<AuthOptionsResponse> GetOptions(CancellationToken cancellationToken) {
        return await authApplicationService.GetOptionsAsync(HttpContext.Request.Host.Host, cancellationToken);
    }

    [HttpPost("login")]
    [AllowAnonymous]
    [ValidateAntiForgeryToken]
    public async Task<IResult> Login([FromForm] LoginRequest request) {
        var returnUrl = SafeReturnUrl(request.ReturnUrl);
        if (!Uri.TryCreate(request.ReturnUrl ?? "/", UriKind.Relative, out _)) {
            request = new LoginRequest {
                Email = request.Email,
                Password = request.Password,
                RememberMe = request.RememberMe,
                ReturnUrl = returnUrl
            };
        }

        var result = await signInManager.PasswordSignInAsync(
            request.Email, request.Password, request.RememberMe, false);

        if (result.Succeeded) {
            logger.LogInformation("User logged in");
            return Results.LocalRedirect(WithPathBase(returnUrl));
        }

        if (result.RequiresTwoFactor) {
            return Results.Redirect(WithPathBase(
                $"/Account/LoginWith2fa?returnUrl={Uri.EscapeDataString(returnUrl)}&rememberMe={request.RememberMe}"));
        }

        if (result.IsLockedOut)
            return Results.Redirect(WithPathBase("/Account/Lockout"));

        return Results.Redirect(WithPathBase(
            $"/Account/Login?error=invalid&returnUrl={Uri.EscapeDataString(returnUrl)}"));
    }

    [HttpPost("2fa")]
    [AllowAnonymous]
    [ValidateAntiForgeryToken]
    public async Task<IResult> TwoFactor([FromForm] TwoFactorLoginRequest request) {
        var user = await signInManager.GetTwoFactorAuthenticationUserAsync();
        if (user is null)
            return Results.Redirect(WithPathBase("/Account/Login?error=expired"));

        var code = request.TwoFactorCode.Replace(" ", string.Empty).Replace("-", string.Empty);
        var result = await signInManager.TwoFactorAuthenticatorSignInAsync(
            code, request.RememberMe, request.RememberMachine);
        var userId = await userManager.GetUserIdAsync(user);

        if (result.Succeeded) {
            logger.LogInformation("User with ID '{UserId}' logged in with 2fa", userId);
            return Results.LocalRedirect(WithPathBase(SafeReturnUrl(request.ReturnUrl)));
        }

        if (result.IsLockedOut)
            return Results.Redirect(WithPathBase("/Account/Lockout"));

        return Results.Redirect(WithPathBase(
            $"/Account/LoginWith2fa?error=invalid&returnUrl={Uri.EscapeDataString(SafeReturnUrl(request.ReturnUrl))}&rememberMe={request.RememberMe}"));
    }

    [HttpPost("recovery-code")]
    [AllowAnonymous]
    [ValidateAntiForgeryToken]
    public async Task<IResult> RecoveryCode([FromForm] RecoveryCodeLoginRequest request) {
        var user = await signInManager.GetTwoFactorAuthenticationUserAsync();
        if (user is null)
            return Results.Redirect(WithPathBase("/Account/Login?error=expired"));

        var result = await signInManager.TwoFactorRecoveryCodeSignInAsync(
            request.RecoveryCode.Replace(" ", string.Empty));
        var userId = await userManager.GetUserIdAsync(user);

        if (result.Succeeded) {
            logger.LogInformation("User with ID '{UserId}' logged in with a recovery code", userId);
            return Results.LocalRedirect(WithPathBase(SafeReturnUrl(request.ReturnUrl)));
        }

        if (result.IsLockedOut)
            return Results.Redirect(WithPathBase("/Account/Lockout"));

        return Results.Redirect(WithPathBase(
            $"/Account/LoginWithRecoveryCode?error=invalid&returnUrl={Uri.EscapeDataString(SafeReturnUrl(request.ReturnUrl))}"));
    }

    [HttpPost("logout")]
    [Authorize]
    [ValidateAntiForgeryToken]
    public async Task<IResult> Logout([FromForm] string? returnUrl) {
        await signInManager.SignOutAsync();
        return Results.LocalRedirect(WithPathBase(SafeReturnUrl(returnUrl)));
    }

    [HttpPost("external/start")]
    [AllowAnonymous]
    [ValidateAntiForgeryToken]
    public IResult StartExternal([FromForm] string provider, [FromForm] string? returnUrl) {
        var callback = UriHelper.BuildRelative(Request.PathBase, "/api/auth/external/callback",
            QueryString.Create("returnUrl", SafeReturnUrl(returnUrl)));
        var properties = signInManager.ConfigureExternalAuthenticationProperties(provider, callback);
        return TypedResults.Challenge(properties, [provider]);
    }

    [AllowAnonymous]
    [HttpGet("external/callback")]
    public async Task<IResult> ExternalCallback([FromQuery] string? returnUrl) {
        var info = await signInManager.GetExternalLoginInfoAsync();
        if (info is null)
            return Results.Redirect(WithPathBase("/Account/Login?error=external"));

        var safeReturnUrl = SafeReturnUrl(returnUrl);
        var result = await signInManager.ExternalLoginSignInAsync(info.LoginProvider, info.ProviderKey, false, true);
        var displayName = info.Principal.FindFirstValue("preferred_username");
        if (string.IsNullOrWhiteSpace(displayName))
            displayName = info.Principal.FindFirstValue("name") ?? info.Principal.FindFirstValue(ClaimTypes.Name);
        if (result.Succeeded) {
            var existingUser = await userManager.FindByLoginAsync(info.LoginProvider, info.ProviderKey);
            if (existingUser is not null && string.IsNullOrWhiteSpace(existingUser.DisplayName) &&
                !string.IsNullOrWhiteSpace(displayName)) {
                existingUser.DisplayName = displayName.Trim();
                var updateResult = await userManager.UpdateAsync(existingUser);
                if (!updateResult.Succeeded)
                    return Results.Redirect(WithPathBase("/Account/Login?error=external"));
            }

            return Results.LocalRedirect(safeReturnUrl);
        }

        if (result.IsLockedOut)
            return Results.Redirect(WithPathBase("/Account/Lockout"));

        var email = info.Principal.FindFirstValue(ClaimTypes.Email);
        if (string.IsNullOrWhiteSpace(email))
            return Results.Redirect(WithPathBase("/Account/Login?error=external-email"));

        var user = await userManager.FindByEmailAsync(email);
        if (user is not null) {
            if (string.IsNullOrWhiteSpace(user.DisplayName) && !string.IsNullOrWhiteSpace(displayName)) {
                user.DisplayName = displayName.Trim();
                var updateResult = await userManager.UpdateAsync(user);
                if (!updateResult.Succeeded)
                    return Results.Redirect(WithPathBase("/Account/Login?error=external"));
            }

            var loginResult = await userManager.AddLoginAsync(user,
                new UserLoginInfo(info.LoginProvider, info.ProviderKey, info.ProviderDisplayName));
            if (!loginResult.Succeeded)
                return Results.Redirect(WithPathBase("/Account/Login?error=external"));
            await signInManager.SignInAsync(user, false, info.LoginProvider);
            return Results.LocalRedirect(safeReturnUrl);
        }

        var configuration = await settingsService.GetConfigurationAsync();
        var isFirstAdmin = await userManager.GetUsersInRoleAsync(AppRoles.Administrator)
            .Then(users => users.Count == 0);
        if (!isFirstAdmin && !configuration.SelfRegistrationEnabled)
            return Results.Redirect(WithPathBase("/Account/Login?error=registration-disabled"));

        var userNumber = (int)await documentStore.Maintenance.SendAsync(
            new NextIdentityForOperation("UserNumbers"));
        user = new ApplicationUser {
            UserName = email, Email = email, EmailConfirmed = true, UserNumber = userNumber,
            DisplayName = string.IsNullOrWhiteSpace(displayName) ? null : displayName.Trim()
        };
        var createResult = await userManager.CreateAsync(user);
        if (!createResult.Succeeded)
            return Results.Redirect(WithPathBase("/Account/Login?error=external"));
        await userManager.AddToRoleAsync(user, isFirstAdmin ? AppRoles.Administrator : AppRoles.User);
        var addLoginResult = await userManager.AddLoginAsync(user,
            new UserLoginInfo(info.LoginProvider, info.ProviderKey, info.ProviderDisplayName));
        if (!addLoginResult.Succeeded)
            return Results.Redirect(WithPathBase("/Account/Login?error=external"));
        await signInManager.SignInAsync(user, false, info.LoginProvider);
        return Results.LocalRedirect(WithPathBase(safeReturnUrl));
    }

    [HttpPost("passkey/request-options")]
    [AllowAnonymous]
    [ValidateAntiForgeryToken]
    public async Task<IResult> PasskeyRequestOptions([FromQuery] string? username) {
        var user = string.IsNullOrWhiteSpace(username) ? null : await userManager.FindByNameAsync(username);
        var json = await signInManager.MakePasskeyRequestOptionsAsync(user);
        return Results.Content(json, "application/json");
    }

    [Authorize]
    [HttpPost("passkey/creation-options")]
    [ValidateAntiForgeryToken]
    public async Task<IResult> PasskeyCreationOptions() {
        var user = await userManager.GetRequiredUserAsync(User);
        var userId = await userManager.GetUserIdAsync(user);
        var userName = await userManager.GetUserNameAsync(user) ?? "User";
        var json = await signInManager.MakePasskeyCreationOptionsAsync(new PasskeyUserEntity {
            Id = userId, Name = userName, DisplayName = userName
        });
        return Results.Content(json, "application/json");
    }

    [HttpPost("passkey/sign-in")]
    [AllowAnonymous]
    [ValidateAntiForgeryToken]
    public async Task<IResult> PasskeySignIn([FromForm] PasskeyRequest request) {
        var result = await signInManager.PasskeySignInAsync(request.CredentialJson);
        if (result.Succeeded)
            return Results.LocalRedirect(WithPathBase(SafeReturnUrl(request.ReturnUrl)));
        if (result.IsLockedOut)
            return Results.Redirect(WithPathBase("/Account/Lockout"));
        return Results.Redirect(WithPathBase(
            $"/Account/Login?error=invalid&returnUrl={Uri.EscapeDataString(SafeReturnUrl(request.ReturnUrl))}"));
    }

    [Authorize]
    [HttpPost("passkey/register")]
    [ValidateAntiForgeryToken]
    public async Task<IResult> RegisterPasskey([FromForm] PasskeyCreationRequest request) {
        var user = await userManager.GetRequiredUserAsync(User);
        var result = await signInManager.PerformPasskeyAttestationAsync(request.CredentialJson);
        if (!result.Succeeded)
            return Results.BadRequest(new { error = result.Failure?.Message ?? "Passkey registration failed." });
        var addResult = await userManager.AddOrUpdatePasskeyAsync(user, result.Passkey!);
        return addResult.Succeeded ? Results.Ok() : Results.BadRequest(addResult.Errors);
    }

    [HttpGet("test-oidc")]
    [AllowAnonymous]
    public async Task<bool> TestOidc([FromQuery] string authority) {
        return await setupService.TestOidcConnectionAsync(authority);
    }

    private string WithPathBase(string path) {
        var pathBase = Request.PathBase.Value;
        return !string.IsNullOrEmpty(pathBase) && path.StartsWith(pathBase + "/", StringComparison.Ordinal)
            ? path
            : string.Concat(pathBase, path);
    }

    private static string SafeReturnUrl(string? returnUrl) {
        if (string.IsNullOrWhiteSpace(returnUrl) || returnUrl == "/") return "/devices";
        return Uri.TryCreate(returnUrl, UriKind.Relative, out _) && returnUrl.StartsWith('/') &&
               !returnUrl.StartsWith("//", StringComparison.Ordinal)
            ? returnUrl
            : "/devices";
    }
}