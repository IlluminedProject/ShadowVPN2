using DnsClient;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Polly;
using Polly.Retry;
using ShadowVPN2.Contracts.Application;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data;
using ShadowVPN2.Data.Certificates;
using ShadowVPN2.Data.Cluster;
using ShadowVPN2.Data.Migrations;
using ShadowVPN2.Data.Protocols;
using ShadowVPN2.Data.Routing;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Data.SingBox.Contributors;
using ShadowVPN2.Frontend;
using ShadowVPN2.Infrastructure.Authentication;
using ShadowVPN2.Infrastructure.Configurations;
using ShadowVPN2.Infrastructure.Containers;
using ShadowVPN2.Infrastructure.RavenDb;
using ShadowVPN2.Infrastructure.RavenDb.Migrations;
using ShadowVPN2.WarpScout;
using ApplicationUpdateService = ShadowVPN2.Frontend.ApplicationUpdateService;

namespace ShadowVPN2.Infrastructure;

public static class ApplicationServices {
    public static void AddApplicationServices(this WebApplicationBuilder builder) {
        builder.Services.AddHttpContextAccessor();
        builder.Services.AddRazorComponents()
            .AddInteractiveServerComponents(options =>
                options.DetailedErrors = builder.Environment.IsDevelopment());
        builder.Services.AddOptions<TestModeOptions>().BindConfiguration("TestMode")
            .Validate(options => options.IsValidFor(builder.Environment.EnvironmentName),
                "TestMode requires ASPNETCORE_ENVIRONMENT=Testing, a token of at least 32 characters and valid setup values")
            .ValidateOnStart();
        builder.Services.AddOptions<SingBoxOptions>().BindConfiguration("SingBox");
        builder.Services.AddOptions<WarpScoutOptions>().BindConfiguration("WarpScout");
        builder.Services.AddOptions<FreeTurnOptions>().BindConfiguration("FreeTurn");
        builder.Services.AddOptions<LocalConfiguration>();
        builder.Services.AddOptions<UpdaterOptions>().BindConfiguration("Updater");
        builder.Services.AddPublicSite();
        builder.Services.AddResiliencePipeline("cluster-update", pipeline => pipeline
            .AddRetry(new RetryStrategyOptions
                { MaxRetryAttempts = 5, Delay = TimeSpan.FromSeconds(5), BackoffType = DelayBackoffType.Linear })
            .AddTimeout(TimeSpan.FromMinutes(20)));
        builder.Services.AddSingleton<JoinStartupState>();
        builder.Services.AddSingleton<ApplicationBootstrapper>();
        builder.Services.AddSingleton<ManagedCertificateService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<ManagedCertificateService>());
        builder.Services.AddSingleton<Http01ChallengeServer>();
        builder.Services.AddSingleton<CertificateSettingsService>();
        builder.Services.AddSingleton<AcmeCertificateService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<AcmeCertificateService>());

        builder.SetupKestrelHttps();
        builder.SetupRavenDb();
        builder.Services.AddSingleton<RavenMigrationLock>();
        builder.Services.AddSingleton<RavenMigrationRunner>();
        builder.Services.AddRavenMigration<AwgHeaderNullabilityMigration>();
        builder.Services.AddRavenMigration<ClusterUpdateDocumentMigration>();
        builder.Services.AddRavenMigration<ManagedCertificateMigration>();
        builder.Services.AddRavenMigration<RouterPolicyMigration>();
        builder.SetupAuthentication();
        builder.SetupIdentity();
        builder.SetupAuthorization();
        builder.SetupContainerValidation();

        builder.Services.AddContainerRegistry();
        builder.Services.AddMemoryCache();
        builder.Services.AddScoped<HttpClient>(services => new HttpClient {
            BaseAddress = new Uri(services.GetRequiredService<NavigationManager>().BaseUri)
        });
        builder.Services.AddScoped<FrontendUserContext>();
        builder.Services.AddScoped<IAuthApplicationService, AuthApplicationService>();
        builder.Services.AddScoped<AccountApplicationService>();
        builder.Services.AddScoped<IAccountApplicationService>(sp =>
            sp.GetRequiredService<AccountApplicationService>());
        builder.Services.AddScoped<DeviceAuthorizationApplicationService>();
        builder.Services.AddScoped<IDeviceAuthorizationApplicationService>(sp =>
            sp.GetRequiredService<DeviceAuthorizationApplicationService>());
        builder.Services.AddScoped<CircuitHandler>(sp =>
            sp.GetRequiredService<DeviceAuthorizationApplicationService>());
        builder.Services.AddScoped<IClientApplicationService, ClientApplicationService>();
        builder.Services.AddScoped<IClientUpdatesService, ClientUpdatesService>();
        builder.Services.AddScoped<ISetupApplicationService, SetupApplicationService>();
        builder.Services.AddScoped<INodeApplicationService, NodeApplicationService>();
        builder.Services.AddScoped<INodeUpdatesService, NodeUpdatesService>();
        builder.Services.AddScoped<IClusterApplicationService, ClusterApplicationService>();
        builder.Services.AddScoped<IRouterApplicationService, RouterApplicationService>();
        builder.Services.AddScoped<IAdminSettingsService, AdminSettingsService>();
        builder.Services.AddScoped<IApplicationUpdateService, ApplicationUpdateService>();
        builder.Services.AddSingleton<GlobalConfigurationService>();
        builder.Services.AddSingleton<WireGuardKeyService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<GlobalConfigurationService>());
        builder.Services.AddSingleton<SetupService>();
        builder.Services.AddScoped<SettingsService>();
        builder.Services.AddScoped<DeviceAuthorizationService>();
        builder.Services.AddSingleton<DeviceAuthorizationNotificationService>();
        builder.Services.AddHostedService<DeviceAuthorizationCleanupService>();
        builder.Services.AddSingleton<DeviceAuthorizationCleanupLease>();
        builder.Services.AddSubscriptions();
        builder.Services.AddSingleton<ProtocolSettingsService>();
        builder.Services.AddSingleton<RouterSettingsValidator>();
        builder.Services.AddSingleton<RouterSettingsService>();
        builder.Services.AddSingleton<WarpAccountService>();
        builder.Services.AddSingleton<WarpScoutRunner>();
        builder.Services.AddSingleton<WarpScoutService>();
        builder.Services.AddSingleton<WarpScoutMeshClient>();
        builder.Services.AddSingleton<NodeWarpPoolService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<NodeWarpPoolService>());

        builder.Services.AddSingleton<ProtocolDomainService>();
        builder.Services.AddSingleton<ClusterSettingsService>();
        builder.Services.AddSingleton<NodeService>();
        builder.Services.AddSingleton<NodeNetworkService>();
        builder.Services.AddSingleton<INodeStatusCheck, SingBoxStatusCheck>();
        builder.Services.AddSingleton<NodeStatusReporter>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<NodeStatusReporter>());
        builder.Services.AddHostedService(sp => sp.GetRequiredService<NodeNetworkService>());
        builder.Services.AddSingleton(_ =>
            new LookupClient(new LookupClientOptions { ThrowDnsErrors = true, UseCache = true }));
        builder.Services.AddSingleton<DomainValidationService>();
        builder.Services.AddSingleton<NodeDomainDnsCheck>();
        builder.Services.AddSingleton<SingBoxProcessManager>();
        builder.Services.AddSingleton<SingBoxRuntimeEndpoint>();
        builder.Services.AddSingleton<SingBoxRuntimeClient>();
        builder.Services.AddSingleton<MeshService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<MeshService>());
        builder.Services.AddSingleton<RouterRouteCompiler>();
        builder.Services.AddHttpClient(nameof(RouterRuleSetSynchronizer))
            .ConfigurePrimaryHttpMessageHandler(RouterRuleSetHttpHandler.Create);
        builder.Services.AddSingleton<IRouterRuleSetCli, RouterRuleSetCli>();
        builder.Services.AddSingleton<RouterRuleSetSourcePreparer>();
        builder.Services.AddSingleton<RouterRuleSetStore>();
        builder.Services.AddSingleton<RouterRuleSetSynchronizer>();
        builder.Services.AddHostedService<RouterRuleSetSyncWorker>();
        builder.Services.AddSingleton<RouterRuntimeClient>();

        builder.Services.AddSingleton<RouterRuntimeService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<RouterRuntimeService>());
        builder.Services.AddSingleton<ISingBoxExtension, RemoveEmptyInboundsExtension>();
        builder.Services.AddSingleton<NaiveProxySharedPortExtension>();
        builder.Services.AddSingleton<ISingBoxExtension>(sp => sp.GetRequiredService<NaiveProxySharedPortExtension>());
        builder.Services.AddSingleton<ISingBoxExtension, PortRangeRedirectService>();
        builder.Services.AddSingleton<ISingBoxExtension, RouterSingBoxExtension>();
        builder.Services.AddSingleton<SingBoxService>();
        builder.Services.AddSingleton<FreeTurnClientIdService>();
        builder.Services.AddSingleton<FreeTurnService>();
        builder.Services.AddSingleton<ISingBoxConfigContributor, DefaultOutboundContributor>();
        builder.Services.AddSingleton<ISingBoxConfigContributor, Hysteria2ConfigContributor>();
        builder.Services.AddSingleton<ISingBoxConfigContributor, NaiveProxyConfigContributor>();
        builder.Services.AddSingleton<ISingBoxConfigContributor, WireGuardAmneziaConfigContributor>();
        builder.Services.AddSingleton<RavenDbClusterAdminClient>();
        builder.Services.AddSingleton<ClusterService>();
        builder.Services.AddSingleton<ClusterUpdateService>();
        builder.Services.AddSingleton<UpdaterClient>();
        builder.Services.AddSingleton<Data.Cluster.ApplicationUpdateService>();
        builder.Services.AddHostedService<ClusterUpdateCoordinator>();
        builder.Services.AddSingleton<PeerCertificateTrustService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<PeerCertificateTrustService>());
        builder.Services.AddHostedService(sp => sp.GetRequiredService<SingBoxService>());
        builder.Services.AddHostedService(sp => sp.GetRequiredService<FreeTurnService>());
        builder.Services.AddControllersWithViews();
        builder.Services.AddSignalR();
    }
}