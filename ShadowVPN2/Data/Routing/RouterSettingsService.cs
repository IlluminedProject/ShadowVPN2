using System.Security.Cryptography;
using System.Text.Json;
using FluentValidation;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Protocols;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Entities;
using ShadowVPN2.Exceptions;
using EntityRouterConfiguration = ShadowVPN2.Entities.Routing.RouterConfiguration;

namespace ShadowVPN2.Data.Routing;

public sealed class RouterSettingsService(
    GlobalConfigurationService globalConfigurationService,
    RouterSettingsValidator validator,
    RouterRuleSetSynchronizer ruleSetSynchronizer) {
    public async Task<RouterSettingsResponse> GetAsync(CancellationToken cancellationToken = default) {
        var configuration = await globalConfigurationService.GetAsync(cancellationToken);
        return new RouterSettingsResponse {
            Enabled = configuration.Router.Enabled,
            RelayPort = configuration.Router.RelayPort,
            DefaultProbeUrl = configuration.Router.DefaultProbeUrl,
            Exits = configuration.Router.Exits,
            Groups = configuration.Router.Groups,
            Rules = configuration.Router.Rules,
            RuleSetSources = configuration.Router.RuleSetSources,
            NodeDefaultRoutes = configuration.Router.NodeDefaultRoutes,
            DefaultRoute = configuration.Router.DefaultRoute
        };
    }

    public async Task UpdateAsync(RouterSettingsRequest request, CancellationToken cancellationToken = default) {
        ArgumentNullException.ThrowIfNull(request);
        await validator.ValidateAndThrowAsync(request, cancellationToken);
        await globalConfigurationService.UpdateAsync(ApplyConfiguration, cancellationToken);

        void ApplyConfiguration(EntityGlobalConfiguration configuration) {
            if (request.Router.Enabled) {
                configuration.RouterSecrets.RelayUsername =
                    string.IsNullOrWhiteSpace(configuration.RouterSecrets.RelayUsername)
                        ? GenerateSecret()
                        : configuration.RouterSecrets.RelayUsername;
                configuration.RouterSecrets.RelayPassword =
                    string.IsNullOrWhiteSpace(configuration.RouterSecrets.RelayPassword)
                        ? GenerateSecret()
                        : configuration.RouterSecrets.RelayPassword;
            }

            configuration.Router = new EntityRouterConfiguration {
                Enabled = request.Router.Enabled,
                RelayPort = request.Router.RelayPort,
                DefaultProbeUrl = request.Router.DefaultProbeUrl,
                Exits = request.Router.Exits,
                Groups = request.Router.Groups,
                Rules = request.Router.Rules,
                RuleSetSources = request.Router.RuleSetSources,
                NodeDefaultRoutes = request.Router.NodeDefaultRoutes,
                DefaultRoute = request.Router.DefaultRoute
            };
            GlobalConfigurationValidator.Validate(configuration);
        }
    }

    public async Task<JsonElement> GetRuleSetTagAsync(Guid sourceId, string tag,
        CancellationToken token) {
        var configuration = await globalConfigurationService.GetAsync(token);
        var source = configuration.Router.RuleSetSources.Find(source => source.Id == sourceId);
        if (source is null)
            throw new AppException(StatusCodes.Status404NotFound, "Save the source before viewing its tags.");
        return await ruleSetSynchronizer.ReadTagAsync(source, tag, token)
               ?? throw new AppException(StatusCodes.Status404NotFound, "The source no longer provides this tag.");
    }

    public Task<RouterRuleSetIndexResponse> GetRuleSetIndexAsync(CancellationToken cancellationToken = default) {
        return ruleSetSynchronizer.GetRuleSetIndexAsync(cancellationToken);
    }

    public Task<RouterRuleSetRefreshResponse> RefreshRuleSetsAsync(RouterRuleSetRefreshRequest request,
        CancellationToken cancellationToken = default) {
        return ruleSetSynchronizer.QueueRefreshAsync(request, cancellationToken);
    }

    private static string GenerateSecret() {
        return Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    }
}