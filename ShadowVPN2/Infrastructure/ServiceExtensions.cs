using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using OpenIddict.Client;
using Raven.Client.Documents;
using Raven.Client.Documents.Session;
using Raven.Client.Util;
using Raven.Identity;
using ShadowVPN2.Contracts.Networking;
using ShadowVPN2.Data;
using ShadowVPN2.Data.Certificates;
using ShadowVPN2.Data.Cluster;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Infrastructure.Authentication;
using ShadowVPN2.Infrastructure.Configurations;
using ShadowVPN2.Infrastructure.Middleware;
using ShadowVPN2.Infrastructure.RavenDb;
using ShadowVPN2.Infrastructure.RavenDb.Configurations;
using ShadowVPN2.Infrastructure.RavenDb.RavenEmbedded;
using IdentityRole = Raven.Identity.IdentityRole;

namespace ShadowVPN2.Infrastructure;

public static class ServiceExtensions {
    public static void SetupRavenDb(this WebApplicationBuilder builder) {
        builder.Services.AddOptions<RavenDbOptions>().BindConfiguration("RavenDb");
        builder.Services.AddSingleton<IDocumentStore>(services => {
            var localConfiguration = services.GetRequiredService<IOptions<LocalConfiguration>>().Value;
            var joinState = services.GetRequiredService<JoinStartupState>();
            var processMonitor = new RavenDbProcessMonitor(
                services.GetRequiredService<IHostApplicationLifetime>(),
                services.GetRequiredService<ILogger<RavenDbProcessMonitor>>());

            EmbeddedServer.Instance.ServerProcessExited += processMonitor.OnServerProcessExited;
            services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopped.Register(() =>
                EmbeddedServer.Instance.ServerProcessExited -= processMonitor.OnServerProcessExited);

            var certificatePath =
                joinState.TemporaryCertificatePath ?? LocalConfiguration.CertificatePfxPath.ToString();
            var nodeNumber = joinState.IsJoining ? joinState.TemporaryNodeNumber : localConfiguration.NodeNumber;
            var store = RavenDbInitializer.Initialize(certificatePath, nodeNumber,
                services.GetRequiredService<IOptions<RavenDbOptions>>().Value,
                (DataUtils.DataFolder / "ravendb").ToString(), joinState.IsJoining,
                (joinState.IsJoining
                    ? joinState.TemporaryTrustPeers
                    : AsyncHelpers.RunSync(() => PeerCertificateTrustService.LoadAsync()))
                .Select(peer => peer.CertificatePem),
                serializer => serializer.Converters.Add(new PortBindingRavenJsonConverter()));

            processMonitor.MarkStartupComplete();
            return store;
        });
        builder.Services.AddScoped<IAsyncDocumentSession>(sp =>
            sp.GetRequiredService<IDocumentStore>().OpenAsyncSession());
        builder.Services.AddSingleton<ClientService>();
    }

    public static void SetupAuthentication(this WebApplicationBuilder builder) {
        builder.Services.AddDataProtection()
            .PersistKeysToFileSystem(new DirectoryInfo((DataUtils.DataFolder / "keys").ToString()))
            .SetApplicationName("ShadowVPN2");
        builder.Services.AddCascadingAuthenticationState();
        builder.Services.AddScoped<IdentityRedirectManager>();
        builder.Services.AddScoped<AuthenticationStateProvider, IdentityRevalidatingAuthenticationStateProvider>();
        builder.Services.AddSingleton<DynamicAuthenticationManager>();
        builder.Services.AddSingleton<DynamicOpenIddictClientRegistrationStore>();
        builder.Services.AddHostedService<DynamicAuthInitializerService>();
        builder.Services.AddOptions<OpenIddictClientOptions>()
            .Configure<DynamicOpenIddictClientRegistrationStore>((options, store) =>
                options.Registrations.AddRange(store.GetRegistrations()));

        builder.Services.AddOpenIddict()
            .AddClient(options => {
                options.AllowDeviceAuthorizationFlow();
                options.DisableTokenStorage();
                options.DisableWebServicesFederationClaimMapping();
                options.UseSystemNetHttp();
            });

        var authBuilder = builder.Services.AddAuthentication(options => {
            options.DefaultScheme = IdentityConstants.ApplicationScheme;
            options.DefaultSignInScheme = IdentityConstants.ExternalScheme;
        });

        if (builder.Environment.IsEnvironment("Testing") &&
            !string.IsNullOrWhiteSpace(builder.Configuration["TestMode:AdminToken"])) {
            authBuilder.AddPolicyScheme(TestModeTokenHandler.PolicyScheme, "Test token or identity cookie", options => {
                options.ForwardDefaultSelector = context =>
                    context.Request.Headers.Authorization.ToString()
                        .StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ||
                    (context.Request.Query.ContainsKey("access_token") &&
                     (context.Request.Path.StartsWithSegments("/api/node/hub") ||
                      context.Request.Path.StartsWithSegments("/api/devices/hub")))
                        ? TestModeTokenHandler.SchemeName
                        : IdentityConstants.ApplicationScheme;
            });
            authBuilder.AddScheme<AuthenticationSchemeOptions, TestModeTokenHandler>(
                TestModeTokenHandler.SchemeName, _ => { });
            builder.Services.PostConfigure<AuthenticationOptions>(options =>
                options.DefaultScheme = TestModeTokenHandler.PolicyScheme);
        }

        authBuilder.AddIdentityCookies();
        builder.Services.ConfigureApplicationCookie(options => {
            options.Events.OnRedirectToLogin = context => {
                if (context.Request.Path.StartsWithSegments("/api")) {
                    context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    return Task.CompletedTask;
                }

                context.Response.Redirect(context.RedirectUri);
                return Task.CompletedTask;
            };
            options.Events.OnRedirectToAccessDenied = context => {
                if (context.Request.Path.StartsWithSegments("/api")) {
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    return Task.CompletedTask;
                }

                context.Response.Redirect(context.RedirectUri);
                return Task.CompletedTask;
            };
        });

        // Register OIDC infrastructure without a real scheme to avoid NullReferenceException in handlers.
        builder.Services.TryAddEnumerable(ServiceDescriptor
            .Singleton<IPostConfigureOptions<OpenIdConnectOptions>, OpenIdConnectPostConfigureOptions>());
    }

    public static void SetupIdentity(this WebApplicationBuilder builder) {
        builder.Services
            .AddIdentityCore<ApplicationUser>(options => {
                options.SignIn.RequireConfirmedAccount = false;
                options.SignIn.RequireConfirmedEmail = false;
                options.SignIn.RequireConfirmedPhoneNumber = false;
            })
            .AddRoles<IdentityRole>()
            .AddRavenDbIdentityStores<ApplicationUser, IdentityRole>()
            .AddSignInManager()
            .AddDefaultTokenProviders();

        builder.Services.Configure<RavenDbIdentityOptions>(options => options.AutoSaveChanges = true);

        builder.Services
            .AddScoped<IUserStore<ApplicationUser>, AdvancedUserStore<ApplicationUser, IdentityRole>>();
    }

    public static void SetupAuthorization(this WebApplicationBuilder builder) {
        builder.Services.AddAuthorization(options => {
            foreach (var permission in AppPermissions.All) {
                options.AddPolicy(permission, policy =>
                    policy.RequireClaim(AppPermissions.PermissionClaimType, permission));
            }
        });

        builder.Services.AddSingleton<RolePermissionInitializer>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<RolePermissionInitializer>());
    }

    public static void SetupContainerValidation(this WebApplicationBuilder builder) {
        builder.Host.UseDefaultServiceProvider((context, options) => {
            options.ValidateScopes = context.HostingEnvironment.IsDevelopment();
            options.ValidateOnBuild = context.HostingEnvironment.IsDevelopment();
        });
    }

    public static void SetupKestrelHttps(this WebApplicationBuilder builder) {
        builder.WebHost.ConfigureKestrel(options => {
            var services = options.ApplicationServices;
            var localConfiguration = services.GetRequiredService<IOptions<LocalConfiguration>>().Value;
            var localNodeCertificate = File.Exists(LocalConfiguration.CertificatePfxPath.Value)
                ? X509CertificateLoader.LoadPkcs12FromFile(LocalConfiguration.CertificatePfxPath.Value, null)
                : null;
            options.ConfigureEndpointDefaults(listenOptions => {
                listenOptions.Use(next =>
                    new HttpsRedirectConnectionMiddleware(next).OnConnectionAsync);
                listenOptions.UseHttps(httpsOptions => {
                    httpsOptions.OnAuthenticate = (connection, sslOptions) => {
                        var meshAddress = IPAddress.Parse($"100.64.0.{localConfiguration.NodeNumber + 10}");
                        var localEndpoint = connection.LocalEndPoint as IPEndPoint;
                        if (localEndpoint is not null &&
                            localEndpoint.Address.MapToIPv4().Equals(meshAddress)) {
                            sslOptions.ClientCertificateRequired = true;
                            sslOptions.RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                                certificate is not null;
                        }
                    };
                    httpsOptions.ServerCertificateSelector = (connection, serverName) => {
                        var localEndpoint = connection?.LocalEndPoint as IPEndPoint;
                        var meshAddress = IPAddress.Parse($"100.64.0.{localConfiguration.NodeNumber + 10}");
                        if (localEndpoint is not null && localEndpoint.Address.MapToIPv4().Equals(meshAddress) &&
                            localNodeCertificate is not null)
                            return localNodeCertificate;

                        var managedCertificates = services.GetRequiredService<ManagedCertificateService>();
                        var localCertificate = managedCertificates.GetCertificate(HostName.ParseOptional(serverName)) ??
                                               managedCertificates.GetDefaultCertificate(
                                                   services.GetRequiredService<IOptions<LocalConfiguration>>().Value
                                                       .NodeId);
                        if (localCertificate is not null) return localCertificate;

                        var sharedPortCertificate = connection?.LocalEndPoint is IPEndPoint endpoint
                            ? services.GetRequiredService<NaiveProxySharedPortExtension>()
                                .GetFallbackCertificate(endpoint.Port)
                            : null;
                        return sharedPortCertificate ?? managedCertificates.GetBootstrapCertificate();
                    };
                });
            });
        });
    }
}