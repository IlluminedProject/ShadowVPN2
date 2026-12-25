using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Raven.Client.Documents;
using ShadowVPN2.Contracts.Networking;
using ShadowVPN2.Data;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Entities;
using ShadowVPN2.Infrastructure.Authentication;
using ShadowVPN2.Infrastructure.Configurations;
using ShadowVPN2.Infrastructure.RavenDb.Configurations;
using ShadowVPN2.Infrastructure.RavenDb.Migrations;
using TruePath.SystemIo;

namespace ShadowVPN2.Infrastructure;

public sealed class ApplicationBootstrapper(
    IConfiguration configuration,
    IHostEnvironment environment,
    IOptions<LocalConfiguration> localConfigurationOptions,
    IOptions<TestModeOptions> testModeOptions,
    RolePermissionInitializer rolePermissionInitializer,
    MeshService meshService,
    IServiceProvider services,
    ILogger<ApplicationBootstrapper> logger) {
    public async Task InitializeAsync() {
        var testMode = testModeOptions.Value;
        if (!testMode.IsValidFor(environment.EnvironmentName)) {
            throw new InvalidOperationException(
                "TestMode requires ASPNETCORE_ENVIRONMENT=Testing, a token of at least 32 characters and valid setup values");
        }

        LocalConfiguration.Path.CreateDirectory();
        var joinToken = configuration["JoinToken"];
        var firstLaunch = FirstLaunchExperienceHelpers.IsFirstLaunch();
        if (firstLaunch && !string.IsNullOrEmpty(joinToken)) {
            var join = await FirstLaunchExperienceHelpers.InitializeFromJoinToken(joinToken, meshService, services);

            logger.LogInformation("Completing cluster join");
            await FirstLaunchExperienceHelpers.CompleteJoinAsync(join.Token, join.Response, join.ConnectedTo,
                join.PeerMeshIp, services.GetRequiredService<IDocumentStore>(), services);
            await RunMigrationsAsync();
            return;
        }

        if (firstLaunch)
            await FirstLaunchExperienceHelpers.InitializeFirstNode();

        localConfigurationOptions.Value.CopyFrom(await LocalConfiguration.LoadAsync());
        await meshService.InitializeFromDatabaseAsync(CancellationToken.None);
        await RunMigrationsAsync();
        if (testModeOptions.Value.IsEnabled && string.IsNullOrEmpty(joinToken)) {
            await rolePermissionInitializer.SynchronizeAsync(
                services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping);
            await InitializeTestNodeAsync(joinToken);
            await meshService.InitializeFromDatabaseAsync(CancellationToken.None);
        }
        await services.GetRequiredService<SingBoxService>().InitializeModeAsync(CancellationToken.None);
    }

    private async Task InitializeTestNodeAsync(string? joinToken) {
        var options = testModeOptions.Value;
        if (!options.IsEnabled || !string.IsNullOrEmpty(joinToken))
            return;

        var setupService = services.GetRequiredService<SetupService>();
        if (!await setupService.NeedsSetupAsync())
            return;

        var store = services.GetRequiredService<IDocumentStore>();
        using (var session = store.OpenAsyncSession()) {
            var nodes = await session.Advanced.LoadStartingWithAsync<EntityClusterNode>("EntityClusterNodes/",
                pageSize: int.MaxValue);
            var existingNode = nodes.FirstOrDefault(node => node.NodeId == localConfigurationOptions.Value.NodeId);
            if (existingNode is null) {
                await setupService.ConfigureNodeAsync(new NodeSetupRequest {
                    NodeName = options.NodeName,
                    Domain = HostName.ParseOptional(options.NodeDomain)
                });
            }
        }

        await rolePermissionInitializer.SynchronizeAsync(
            services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping);
        using (var scope = services.CreateScope()) {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = await userManager.FindByEmailAsync(options.AdminEmail);
            if (user is null) {
                await setupService.ConfigureLocalAuthAsync(new LocalAuthSetupRequest {
                    Email = options.AdminEmail,
                    Password = options.EffectiveAdminPassword
                });
            }
            else {
                if (!await userManager.IsInRoleAsync(user, AppRoles.Administrator)) {
                    var result = await userManager.AddToRoleAsync(user, AppRoles.Administrator);
                    if (!result.Succeeded) {
                        throw new InvalidOperationException(string.Join(", ",
                            result.Errors.Select(error => error.Description)));
                    }
                }
            }
        }

        await setupService.FinishSetupAsync();
        logger.LogInformation("Test mode setup completed for node {NodeName} and admin {AdminEmail}",
            options.NodeName, options.AdminEmail);
    }

    private async Task RunMigrationsAsync() {
        var runner = services.GetRequiredService<RavenMigrationRunner>();
        var cancellationToken = services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping;
        var options = services.GetRequiredService<IOptions<RavenDbOptions>>().Value;
        await runner.RunAsync(options.ApplyRouterPolicyMigration ? int.MaxValue : 5, cancellationToken);
    }
}