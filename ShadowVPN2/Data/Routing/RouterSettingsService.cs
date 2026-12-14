using System.Security.Cryptography;
using FluentValidation;
using FluentValidation.Results;
using ShadowVPN2.Contracts.Routing;
using ShadowVPN2.Data.Protocols;
using ShadowVPN2.Data.SingBox;
using ShadowVPN2.Entities.Routing;
using EntityRouterConfiguration = ShadowVPN2.Entities.Routing.RouterConfiguration;

namespace ShadowVPN2.Data.Routing;

public sealed class RouterSettingsService(
    GlobalConfigurationService globalConfigurationService,
    RouterSettingsValidator validator,
    RouterRuleSetSynchronizer ruleSetSynchronizer,
    WarpAccountService warpAccountService) {
    public async Task<RouterSettingsResponse> GetAsync(CancellationToken cancellationToken = default) {
        var configuration = await globalConfigurationService.GetAsync(cancellationToken);
        return new RouterSettingsResponse {
            Enabled = configuration.Router.Enabled,
            RelayPort = configuration.Router.RelayPort,
            DefaultProbeUrl = configuration.Router.DefaultProbeUrl,
            Exits = configuration.Router.Exits,
            Groups = configuration.Router.Groups,
            Rules = configuration.Router.Rules,
            RuleSets = configuration.Router.RuleSets,
            NodeDefaultRoutes = configuration.Router.NodeDefaultRoutes,
            DefaultRoute = configuration.Router.DefaultRoute
        };
    }

    public async Task UpdateAsync(RouterSettingsRequest request, CancellationToken cancellationToken = default) {
        ArgumentNullException.ThrowIfNull(request);
        await validator.ValidateAndThrowAsync(request, cancellationToken);
        await ValidateWarpAccountsAsync(request, cancellationToken);
        var requiredRuleSets = request.Router.Enabled
            ? request.Router.Rules.Where(rule => rule.Enabled)
                .SelectMany(rule => rule.GeoIpRuleSetIds.Concat(rule.GeoSiteRuleSetIds).Concat(rule.CustomRuleSetIds))
                .Distinct()
            : [];
        await ruleSetSynchronizer.SynchronizeAsync(request.Router.RuleSets, RouterSingBoxExtension.RuleSetDirectory,
            requiredRuleSets, cancellationToken: cancellationToken);
        await globalConfigurationService.UpdateAsync(configuration => {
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
                RuleSets = request.Router.RuleSets,
                NodeDefaultRoutes = request.Router.NodeDefaultRoutes,
                DefaultRoute = request.Router.DefaultRoute
            };
            GlobalConfigurationValidator.Validate(configuration);
        }, cancellationToken);
    }

    private async Task ValidateWarpAccountsAsync(RouterSettingsRequest request, CancellationToken cancellationToken) {
        var warpExits = request.Router.Exits
            .Select((exit, index) => (exit, index))
            .Where(item => item.exit.Target is WarpWireGuardExitTarget or WarpMasqueExitTarget)
            .ToList();
        if (warpExits.Count == 0) return;

        var accountIds = warpExits.Select(item => item.exit.Target switch {
            WarpWireGuardExitTarget target => target.AccountId,
            WarpMasqueExitTarget target => target.AccountId,
            _ => Guid.Empty
        }).Distinct();
        var accounts = await warpAccountService.LoadAsync(accountIds, cancellationToken);
        var failures = new List<ValidationFailure>();

        foreach (var (exit, index) in warpExits) {
            var (accountId, protocol, hasCredentials) = exit.Target switch {
                WarpWireGuardExitTarget target => (target.AccountId, "WireGuard",
                    (Func<EntityWarpAccount, bool>)(account => account.HasWireGuard)),
                WarpMasqueExitTarget target => (target.AccountId, "MASQUE", account => account.HasMasque),
                _ => throw new InvalidOperationException()
            };
            var property = $"Router.Exits[{index}].Target.AccountId";
            if (!accounts.TryGetValue(accountId, out var account))
                failures.Add(new ValidationFailure(property, "WARP account does not exist"));
            else if (!hasCredentials(account)) {
                failures.Add(new ValidationFailure(property,
                    $"WARP account does not contain {protocol} credentials"));
            }
        }

        if (failures.Count > 0) throw new ValidationException(failures);
    }

    private static string GenerateSecret() {
        return Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    }
}