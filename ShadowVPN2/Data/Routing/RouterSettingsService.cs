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
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

    public async Task<RouterSettingsResponse> GetAsync(CancellationToken cancellationToken = default,
        bool includeSecrets = false) {
        var configuration = await globalConfigurationService.GetAsync(cancellationToken);
        return new RouterSettingsResponse {
            Enabled = configuration.Router.Enabled,
            RelayPort = configuration.Router.RelayPort,
            DefaultProbeUrl = configuration.Router.DefaultProbeUrl,
            Exits = configuration.Router.Exits.Select(exit => exit.Target is ExternalProxyExitTarget proxy
                ? CopyExit(exit, proxy, proxy.Protocol, proxy.Endpoint, includeSecrets ? proxy.OutboundJson : null,
                    !string.IsNullOrWhiteSpace(proxy.OutboundJson))
                : exit).ToList(),
            Policies = configuration.Router.Policies,
            NodeTags = configuration.Router.NodeTags,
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
            if (configuration.Router.LegacyStorage is not null)
                throw new AppException(StatusCodes.Status409Conflict,
                    "Router settings cannot be changed until the router policy migration is complete.");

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
                Exits = request.Router.Exits.Select(exit => PrepareExit(exit, configuration.Router.Exits)).ToList(),
                Policies = request.Router.Policies,
                NodeTags = request.Router.NodeTags.Select(item => new RouterNodeTags {
                    NodeId = item.NodeId, Tags = item.Tags.Select(RouterPolicyResolver.NormalizeManualTag).ToList()
                }).ToList(),
                Rules = request.Router.Rules,
                RuleSetSources = request.Router.RuleSetSources,
                NodeDefaultRoutes = request.Router.NodeDefaultRoutes,
                DefaultRoute = request.Router.DefaultRoute
            };
            GlobalConfigurationValidator.Validate(configuration);
        }
    }

    public async Task<ExternalProxySecretResponse> GetExternalProxySecretAsync(Guid exitId, CancellationToken token) {
        var config = await globalConfigurationService.GetAsync(token);
        var proxy = FindProxy(config.Router.Exits, exitId);
        if (proxy is null || string.IsNullOrWhiteSpace(proxy.OutboundJson)) {
            throw new AppException(StatusCodes.Status404NotFound,
                "This router exit has no saved external proxy secret.");
        }

        using var json = JsonDocument.Parse(proxy.OutboundJson);
        return new ExternalProxySecretResponse(exitId, proxy.Protocol, proxy.Endpoint,
            JsonSerializer.Serialize(json.RootElement, IndentedJson));
    }

    private static ExternalProxyExitTarget? FindProxy(List<RouterExit> exits, Guid exitId) {
        return exits.Find(exit => exit.Id == exitId)?.Target as ExternalProxyExitTarget;
    }

    private static RouterExit PrepareExit(RouterExit exit, List<RouterExit> savedExits) {
        if (exit.Target is not ExternalProxyExitTarget proxy) {
            return new RouterExit {
                Id = exit.Id, Name = exit.Name, Target = exit.Target, AllowMeshFallback = exit.AllowMeshFallback,
                Tags = exit.Tags.Select(RouterPolicyResolver.NormalizeManualTag).ToList()
            };
        }

        if (string.IsNullOrWhiteSpace(proxy.OutboundJson)) {
            var saved = FindProxy(savedExits, exit.Id);
            if (saved is null || string.IsNullOrWhiteSpace(saved.OutboundJson)) {
                throw new AppException(StatusCodes.Status400BadRequest,
                    "Import an external proxy before saving this exit.");
            }

            return CopyExit(exit, proxy, saved.Protocol, saved.Endpoint, saved.OutboundJson, true);
        }

        try {
            var candidate = ExternalProxyParser.NormalizeOutbound(proxy.OutboundJson);
            return CopyExit(exit, proxy, candidate.Protocol, ExternalProxyParser.Endpoint(candidate),
                candidate.OutboundJson, true);
        }
        catch (Exception exception) when (exception is ArgumentException or JsonException or InvalidOperationException
                                              or FormatException) {
            throw new AppException(StatusCodes.Status400BadRequest, "Invalid sing-box external proxy outbound.");
        }
    }

    private static RouterExit CopyExit(RouterExit exit, ExternalProxyExitTarget proxy, string protocol,
        string endpoint, string? outboundJson, bool hasSecret) {
        return new RouterExit {
            Id = exit.Id,
            Name = exit.Name,
            Tags = exit.Tags.Select(RouterPolicyResolver.NormalizeManualTag).ToList(),
            AllowMeshFallback = exit.AllowMeshFallback,
            Target = new ExternalProxyExitTarget {
                Protocol = protocol, Endpoint = endpoint, OutboundJson = outboundJson, HasSecret = hasSecret,
                NodeScope = proxy.NodeScope, NodeIds = proxy.NodeIds is null ? [] : [.. proxy.NodeIds]
            }
        };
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