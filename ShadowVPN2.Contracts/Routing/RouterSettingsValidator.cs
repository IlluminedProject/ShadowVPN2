using FluentValidation;

namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterSettingsValidator : AbstractValidator<RouterSettingsDto> {
    public RouterSettingsValidator() {
        RuleFor(x => x.Router).NotNull();
        RuleFor(x => x.Router.RelayPort).InclusiveBetween(1, 65535);
        RuleFor(x => x.Router.DefaultProbeUrl).NotEmpty().Must(BeAbsoluteHttpUrl);
        RuleFor(x => x.Router.DefaultRoute).NotNull();
        RuleForEach(x => x.Router.Exits).ChildRules(exit => {
            exit.RuleFor(x => x.Id).NotEmpty();
            exit.RuleFor(x => x.Name).NotEmpty();
            exit.RuleFor(x => x.Target).NotNull();
        });
        RuleFor(x => x.Router.Exits).Must(HaveUniqueExitIds);
        RuleForEach(x => x.Router.Groups).ChildRules(group => {
            group.RuleFor(x => x.Id).NotEmpty();
            group.RuleFor(x => x.Name).NotEmpty();
            group.RuleFor(x => x.ExitIds).NotEmpty().Must(ids => ids.Distinct().Count() == ids.Count);
            group.RuleFor(x => x.ProbeIntervalSeconds).GreaterThan(0);
            group.RuleFor(x => x.ProbeTimeoutMilliseconds).GreaterThan(0);
            group.RuleFor(x => x.SwitchToleranceMilliseconds).GreaterThanOrEqualTo(0);
            group.RuleFor(x => x.ProbeUrl).Must(url => url is null || BeAbsoluteHttpUrl(url));
        });
        RuleFor(x => x.Router.Groups).Must(HaveUniqueGroupIds);
        RuleForEach(x => x.Router.Rules).ChildRules(rule => {
            rule.RuleFor(x => x.Id).NotEmpty();
            rule.RuleFor(x => x.Name).NotEmpty();
            rule.RuleFor(x => x.Route).SetValidator(new RouterRouteValidator());
            rule.RuleFor(x => x).Must(HasConditions).When(x => x.Enabled)
                .WithMessage("Enabled rules must have at least one condition");
        });
        RuleFor(x => x.Router.Rules).Must(HaveUniqueRuleIds);
        RuleFor(x => x.Router.DefaultRoute).SetValidator(new RouterRouteValidator());
        RuleFor(x => x.Router.Groups).Must((settings, groups) => groups.All(group =>
            group.ExitIds.All(id => settings.Router.Exits.Any(exit => exit.Id == id))));
        RuleFor(x => x.Router.Rules).Must((settings, rules) => rules.All(rule =>
            rule.GeoIpRuleSetIds.Concat(rule.GeoSiteRuleSetIds).Concat(rule.CustomRuleSetIds)
                .All(id => settings.Router.RuleSets.Any(ruleSet => ruleSet.Id == id))));
        RuleFor(x => x.Router.RuleSets).Must(HaveUniqueRuleSetIds);
        RuleForEach(x => x.Router.RuleSets).ChildRules(ruleSet => {
            ruleSet.RuleFor(x => x.Id).NotEmpty();
            ruleSet.RuleFor(x => x.Name).NotEmpty();
            ruleSet.RuleFor(x => x.CatalogName).NotEmpty().When(x => x.Source != RouterRuleSetSource.CustomUrl);
            ruleSet.RuleFor(x => x.Url).Must(url =>
                url is null || Uri.TryCreate(url, UriKind.Absolute, out var parsed) &&
                parsed.Scheme == Uri.UriSchemeHttps);
            ruleSet.RuleFor(x => x.Url).NotEmpty().When(x => x.Source == RouterRuleSetSource.CustomUrl);
        });
    }

    private static bool HaveUniqueRuleIds(IReadOnlyCollection<RouterRule> rules) =>
        rules.All(rule => rule.Id != Guid.Empty) && rules.Select(rule => rule.Id).Distinct().Count() == rules.Count;

    private static bool BeAbsoluteHttpUrl(string value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https";

    private static bool HaveUniqueExitIds(IReadOnlyCollection<RouterExit> exits) =>
        exits.All(exit => exit.Id != Guid.Empty) && exits.Select(exit => exit.Id).Distinct().Count() == exits.Count;

    private static bool HaveUniqueGroupIds(IReadOnlyCollection<RouterGroup> groups) =>
        groups.All(group => group.Id != Guid.Empty) &&
        groups.Select(group => group.Id).Distinct().Count() == groups.Count;

    private static bool HaveUniqueRuleSetIds(IReadOnlyCollection<RouterRuleSet> ruleSets) =>
        ruleSets.All(ruleSet => ruleSet.Id != Guid.Empty) &&
        ruleSets.Select(ruleSet => ruleSet.Id).Distinct().Count() == ruleSets.Count;

    private static bool HasConditions(RouterRule rule) => rule.Domains.Count + rule.DomainSuffixes.Count +
        rule.DestinationCidrs.Count + rule.DestinationPorts.Count + rule.Networks.Count +
        rule.GeoIpRuleSetIds.Count + rule.GeoSiteRuleSetIds.Count + rule.CustomRuleSetIds.Count > 0;
}