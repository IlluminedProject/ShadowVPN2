using System.Net;
using System.Net.Sockets;
using FluentValidation;
using ShadowVPN2.Contracts.Protocols;

namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterSettingsValidator : AbstractValidator<RouterSettingsRequest> {
    public RouterSettingsValidator() {
        RuleFor(x => x.Router).NotNull().WithMessage("Router settings are required");
        When(x => x.Router is not null, () => {
            RuleFor(x => x.Router.Enabled).NotNull();
            RuleFor(x => x.Router.RelayPort).InclusiveBetween(1, 65535);
            RuleFor(x => x.Router.DefaultProbeUrl).NotEmpty().Must(IsHttpUrl)
                .WithMessage("Default probe URL must be an absolute HTTP or HTTPS URL");
            RuleFor(x => x.Router.DefaultRoute).NotNull().WithMessage("Default route is required")
                .SetValidator(new RouterRouteValidator());
            RuleFor(x => x.Router.Exits).NotNull().WithMessage("Exits collection is required");
            RuleForEach(x => x.Router.Exits).NotNull().WithMessage("Exit entries cannot be null").ChildRules(exit => {
                exit.RuleFor(x => x.Id).NotEmpty();
                exit.RuleFor(x => x.Name).NotEmpty();
                exit.RuleFor(x => x.Target).NotNull().WithMessage("Exit target is required")
                    .SetInheritanceValidator(validators => {
                        validators.Add(CreateWireGuardValidator());
                        validators.Add(CreateMasqueValidator());
                    });
                exit.When(x => x.Target is not null, () => exit.RuleFor(x => x.Target).Must(target => target switch {
                    NodeExitTarget node => node.NodeId != Guid.Empty,
                    LocalDirectExitTarget direct => IsAddress(direct.Inet4BindAddress, AddressFamily.InterNetwork) &&
                                                    IsAddress(direct.Inet6BindAddress, AddressFamily.InterNetworkV6),
                    WarpWireGuardExitTarget or WarpMasqueExitTarget => true,
                    _ => false
                }).WithMessage("Exit target must contain a valid node ID or valid IPv4/IPv6 bind addresses"));
            });
            RuleFor(x => x.Router.Exits).Must(UniqueExits).WithMessage("Exit IDs must be unique and non-empty")
                .DependentRules(() => RuleFor(x => x.Router.Exits).Custom(ValidateDetours));
            RuleFor(x => x.Router.Groups).NotNull().WithMessage("Groups collection is required");
            RuleForEach(x => x.Router.Groups).NotNull().WithMessage("Group entries cannot be null")
                .ChildRules(group => {
                    group.RuleFor(x => x.Id).NotEmpty();
                    group.RuleFor(x => x.Name).NotEmpty();
                    group.RuleFor(x => x.ExitIds).NotNull().NotEmpty().WithMessage("Groups require at least one exit")
                        .Must(ids => ids is not null && ids.Distinct().Count() == ids.Count)
                        .WithMessage("Group exit IDs must be unique");
                    group.RuleFor(x => x.ProbeIntervalSeconds).GreaterThan(0);
                    group.RuleFor(x => x.ProbeTimeoutMilliseconds).GreaterThan(0);
                    group.RuleFor(x => x.SwitchToleranceMilliseconds).GreaterThanOrEqualTo(0);
                    group.RuleFor(x => x.ProbeUrl).Must(url => url is null || IsHttpUrl(url))
                        .WithMessage("Group probe URL must be an absolute HTTP or HTTPS URL");
                });
            RuleFor(x => x.Router.Groups).Must(UniqueGroups).WithMessage("Group IDs must be unique and non-empty");
            RuleFor(x => x.Router.Rules).NotNull().WithMessage("Rules collection is required");
            RuleForEach(x => x.Router.Rules).NotNull().WithMessage("Rule entries cannot be null").ChildRules(rule => {
                rule.RuleFor(x => x.Id).NotEmpty();
                rule.RuleFor(x => x.Name).NotEmpty();
                rule.RuleFor(x => x.NodeScope).IsInEnum().WithMessage("Rule node scope is invalid");
                rule.RuleFor(x => x.NodeIds).Must((item, ids) => item.NodeScope switch {
                    RouterRuleNodeScope.All => ids is null || ids.Count == 0,
                    RouterRuleNodeScope.Include or RouterRuleNodeScope.Exclude => ids is { Count: > 0 } &&
                        ids.All(id => id != Guid.Empty) && ids.Distinct().Count() == ids.Count,
                    _ => false
                }).WithMessage(
                    "Rule node scope requires an empty node list for All or unique non-empty node IDs for Include/Exclude");
                rule.RuleFor(x => x.Domains).NotNull();
                rule.RuleFor(x => x.DomainSuffixes).NotNull();
                rule.RuleFor(x => x.DestinationCidrs).NotNull()
                    .Must(values => values is not null && values.All(IsValidCidr))
                    .WithMessage("Destination CIDRs must be valid IP network prefixes");
                rule.RuleFor(x => x.DestinationPorts).NotNull()
                    .Must(values =>
                        values is not null && values.All(value =>
                            value is not null && value.From >= 1 && value.From <= value.To))
                    .WithMessage("Destination port ranges must satisfy 1 <= From <= To");
                rule.RuleFor(x => x.Networks).NotNull();
                rule.RuleFor(x => x.GeoIpRuleSetIds).NotNull();
                rule.RuleFor(x => x.GeoSiteRuleSetIds).NotNull();
                rule.RuleFor(x => x.CustomRuleSetIds).NotNull();
                rule.RuleFor(x => x.Route).NotNull().WithMessage("Rule route is required")
                    .SetValidator(new RouterRouteValidator());
                rule.RuleFor(x => x).Must(HasConditions).When(x => x.Enabled)
                    .WithMessage("Enabled rules must have at least one condition");
            });
            RuleFor(x => x.Router.Rules).Must(UniqueRules).WithMessage("Rule IDs must be unique and non-empty");
            RuleFor(x => x.Router.RuleSets).NotNull().WithMessage("Rule sets collection is required");
            RuleForEach(x => x.Router.RuleSets).NotNull().WithMessage("Rule set entries cannot be null")
                .ChildRules(set => {
                    set.RuleFor(x => x.Id).NotEmpty();
                    set.RuleFor(x => x.Name).NotEmpty();
                    set.RuleFor(x => x.CatalogName).NotEmpty().When(x =>
                        x.Source is RouterRuleSetSource.GeoIpCatalog or RouterRuleSetSource.GeoSiteCatalog);
                    set.RuleFor(x => x.Format).Equal(RouterRuleSetFormat.Binary).When(x =>
                            x.Source is RouterRuleSetSource.GeoIpCatalog or RouterRuleSetSource.GeoSiteCatalog)
                        .WithMessage("Catalog rule sets use binary .srs format");
                    set.RuleFor(x => x.Url).Must(url => url is null || IsHttpsRuleSetUrl(url))
                        .When(x => x.Source == RouterRuleSetSource.CustomUrl)
                        .WithMessage("Custom rule set URLs must use HTTPS and end in .srs or .json");
                    set.RuleFor(x => x.Url).NotEmpty().When(x => x.Source == RouterRuleSetSource.CustomUrl);
                    set.RuleFor(x => x).Must(set => set.Source != RouterRuleSetSource.CustomUrl ||
                                                    CustomUrlMatchesFormat(set.Url, set.Format))
                        .WithMessage("Custom rule set URL extension must match its selected format");
                });
            RuleFor(x => x.Router.RuleSets).Must(UniqueRuleSets)
                .WithMessage("Rule set IDs must be unique and non-empty");
            RuleFor(x => x.Router.NodeDefaultRoutes).NotNull()
                .WithMessage("Node default routes collection is required");
            RuleForEach(x => x.Router.NodeDefaultRoutes).NotNull()
                .WithMessage("Node default route entries cannot be null")
                .ChildRules(item => {
                    item.RuleFor(x => x.NodeId).NotEmpty();
                    item.RuleFor(x => x.Route).NotNull().WithMessage("Node default route is required")
                        .SetValidator(new RouterRouteValidator());
                });
            RuleFor(x => x.Router.NodeDefaultRoutes).Must(items => items is not null &&
                                                                   items.All(item =>
                                                                       item is not null && item.NodeId != Guid.Empty) &&
                                                                   items.Where(item => item is not null)
                                                                       .Select(item => item.NodeId).Distinct()
                                                                       .Count() == items.Count)
                .WithMessage("Node default routes require unique non-empty node IDs");
            RuleFor(x => x.Router.NodeDefaultRoutes).Must((request, items) => items is not null &&
                                                                              items.All(item =>
                                                                                  item is not null &&
                                                                                  RouteResolves(request.Router,
                                                                                      item.Route)))
                .WithMessage("Node default route targets and backup groups must refer to configured exits or groups");
            RuleFor(x => x.Router.Groups).Must((request, groups) => groups is not null && groups.All(group =>
                    group is not null && group.ExitIds is not null && group.ExitIds.All(id =>
                        request.Router.Exits is not null &&
                        request.Router.Exits.Any(exit => exit is not null && exit.Id == id))))
                .WithMessage("Every group exit ID must refer to a configured exit");
            RuleFor(x => x.Router.Rules).Must((request, rules) => rules is not null && rules.All(rule =>
                    rule is not null && rule.GeoIpRuleSetIds is not null && rule.GeoSiteRuleSetIds is not null &&
                    rule.CustomRuleSetIds is not null &&
                    rule.GeoIpRuleSetIds.All(id =>
                        HasSet(request.Router.RuleSets, id, RouterRuleSetSource.GeoIpCatalog)) &&
                    rule.GeoSiteRuleSetIds.All(id =>
                        HasSet(request.Router.RuleSets, id, RouterRuleSetSource.GeoSiteCatalog)) &&
                    rule.CustomRuleSetIds.All(id =>
                        HasSet(request.Router.RuleSets, id, RouterRuleSetSource.CustomUrl))))
                .WithMessage("Rule set references must exist and match their required source category");
            RuleFor(x => x.Router.Rules)
                .Must((request, rules) => rules is not null &&
                                          rules.All(rule =>
                                              rule is not null && RouteResolves(request.Router, rule.Route)))
                .WithMessage("Route targets and backup groups must refer to configured exits or groups");
            RuleFor(x => x.Router.DefaultRoute).Must(route => route is not null)
                .WithMessage("Default route is required");
            RuleFor(x => x.Router.DefaultRoute).Must((request, route) => RouteResolves(request.Router, route))
                .WithMessage("Default route targets and backup groups must refer to configured exits or groups");
        });
    }

    private static InlineValidator<WarpWireGuardExitTarget> CreateWireGuardValidator() {
        var validator = new InlineValidator<WarpWireGuardExitTarget>();
        validator.RuleFor(x => x.NodeId).NotEmpty();
        validator.RuleFor(x => x.AccountId).NotEmpty();
        validator.RuleFor(x => x.EndpointAddress).NotEmpty();
        validator.RuleFor(x => x.EndpointPort).InclusiveBetween(1, 65535);
        validator.RuleFor(x => x.Mtu).InclusiveBetween(1280, 1500);
        validator.RuleFor(x => x.Reserved).Must(bytes => bytes is null or { Length: 3 })
            .WithMessage("WireGuard reserved field must contain exactly three bytes");
        validator.RuleFor(x => x.Inet4BindAddress).Must(address => IsAddress(address, AddressFamily.InterNetwork));
        validator.RuleFor(x => x.Inet6BindAddress).Must(address => IsAddress(address, AddressFamily.InterNetworkV6));
        validator.RuleFor(x => x.AmneziaWg!).SetValidator(new AwgSettingsValidator());
        validator.RuleFor(x => x.AmneziaWg!).ChildRules(awg =>
            awg.RuleFor(x => x.Jmax)
                .Must((options, max) => !max.HasValue || !options.Jmin.HasValue || options.Jmin <= max)
                .WithMessage("Jmax must be greater than or equal to Jmin"));
        return validator;
    }

    private static InlineValidator<WarpMasqueExitTarget> CreateMasqueValidator() {
        var validator = new InlineValidator<WarpMasqueExitTarget>();
        validator.RuleFor(x => x.NodeId).NotEmpty();
        validator.RuleFor(x => x.AccountId).NotEmpty();
        validator.RuleFor(x => x.EndpointAddress).NotEmpty();
        validator.RuleFor(x => x.EndpointPort).InclusiveBetween(1, 65535);
        validator.RuleFor(x => x.Mtu).InclusiveBetween(1280, 1500);
        validator.RuleFor(x => x.HttpVersion).IsInEnum();
        validator.RuleFor(x => x.Inet4BindAddress).Must(address => IsAddress(address, AddressFamily.InterNetwork));
        validator.RuleFor(x => x.Inet6BindAddress).Must(address => IsAddress(address, AddressFamily.InterNetworkV6));
        return validator;
    }


    private static void ValidateDetours(List<RouterExit> exits, ValidationContext<RouterSettingsRequest> context) {
        if (!exits.Exists(exit => GetDetourExitId(exit.Target).HasValue)) return;

        var exitIndices = new Dictionary<Guid, int>(exits.Count);
        for (var index = 0; index < exits.Count; index++)
            exitIndices.Add(exits[index].Id, index);

        var visitedOn = new int[exits.Count];
        for (var start = 0; start < exits.Count; start++) {
            // Revisiting an exit during this traversal closes a cycle. Other visited exits were already checked.
            var traversal = start + 1;
            var current = start;
            while (visitedOn[current] == 0 && GetDetourExitId(exits[current].Target) is { } detourId) {
                visitedOn[current] = traversal;
                if (!exitIndices.TryGetValue(detourId, out var next)) {
                    context.AddFailure($"Router.Exits[{current}].Target.DetourExitId", "Detour exit must exist");
                    break;
                }

                var detour = exits[next].Target;
                var error = next == current
                    ? "Detour exit cannot refer to itself"
                    : detour is not LocalDirectExitTarget && GetNodeId(detour) != GetNodeId(exits[current].Target)
                        ? "Detour exit must be on the same node or be a local direct exit"
                        : visitedOn[next] == traversal
                            ? "Detour exits cannot form a cycle"
                            : null;
                if (error is not null) {
                    context.AddFailure($"Router.Exits[{current}].Target.DetourExitId", error);
                    break;
                }

                current = next;
            }
        }
    }

    private static Guid? GetDetourExitId(RouterExitTarget target) {
        return target switch {
            WarpWireGuardExitTarget wireGuard => wireGuard.DetourExitId,
            WarpMasqueExitTarget masque => masque.DetourExitId,
            _ => null
        };
    }

    private static Guid? GetNodeId(RouterExitTarget target) {
        return target switch {
            NodeExitTarget node => node.NodeId,
            WarpWireGuardExitTarget wireGuard => wireGuard.NodeId,
            WarpMasqueExitTarget masque => masque.NodeId,
            _ => null
        };
    }

    private static bool RouteResolves(RouterSettingsDto? settings, RouterRoute? route) {
        return settings is not null &&
               route is not null && route.Kind switch {
                   RouterRouteKind.Exit => route.TargetId.HasValue && settings.Exits is not null &&
                                           settings.Exits.Any(item => item is not null && item.Id == route.TargetId),
                   RouterRouteKind.Group => route.TargetId.HasValue && settings.Groups is not null &&
                                            settings.Groups.Any(item => item is not null && item.Id == route.TargetId),
                   RouterRouteKind.Local or RouterRouteKind.Block => !route.TargetId.HasValue,
                   _ => false
               } && (!route.BackupGroupId.HasValue || (settings.Groups is not null &&
                                                       settings.Groups.Any(item =>
                                                           item is not null && item.Id == route.BackupGroupId)));
    }

    private static bool HasSet(IReadOnlyCollection<RouterRuleSet?>? sets, Guid id, RouterRuleSetSource source) {
        return sets is not null && sets.Any(item => item is not null && item.Id == id && item.Source == source);
    }

    private static bool HasConditions(RouterRule rule) {
        return rule.Domains is not null && rule.DomainSuffixes is not null &&
               rule.DestinationCidrs is not null &&
               rule.DestinationPorts is not null &&
               rule.Networks is not null &&
               rule.GeoIpRuleSetIds is not null &&
               rule.GeoSiteRuleSetIds is not null &&
               rule.CustomRuleSetIds is not null && rule.Domains.Count +
               rule.DomainSuffixes.Count + rule.DestinationCidrs.Count +
               rule.DestinationPorts.Count + rule.Networks.Count +
               rule.GeoIpRuleSetIds.Count + rule.GeoSiteRuleSetIds.Count +
               rule.CustomRuleSetIds.Count > 0;
    }

    private static bool UniqueExits(IReadOnlyCollection<RouterExit?>? items) {
        return items is not null &&
               items.All(item => item is not null && item.Id != Guid.Empty) &&
               items.Select(item => item!.Id).Distinct().Count() == items.Count;
    }

    private static bool UniqueGroups(IReadOnlyCollection<RouterGroup?>? items) {
        return items is not null &&
               items.All(item => item is not null && item.Id != Guid.Empty) &&
               items.Select(item => item!.Id).Distinct().Count() == items.Count;
    }

    private static bool UniqueRules(IReadOnlyCollection<RouterRule?>? items) {
        return items is not null &&
               items.All(item => item is not null && item.Id != Guid.Empty) &&
               items.Select(item => item!.Id).Distinct().Count() == items.Count;
    }

    private static bool UniqueRuleSets(IReadOnlyCollection<RouterRuleSet?>? items) {
        return items is not null &&
               items.All(item => item is not null && item.Id != Guid.Empty) &&
               items.Select(item => item!.Id).Distinct().Count() == items.Count;
    }

    private static bool IsHttpUrl(string? value) {
        return value is not null &&
               Uri.TryCreate(value, UriKind.Absolute, out var uri) &&
               uri.Scheme is "http" or "https";
    }

    private static bool IsHttpsRuleSetUrl(string value) {
        return Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps &&
               (uri.AbsolutePath.EndsWith(".srs", StringComparison.OrdinalIgnoreCase) ||
                uri.AbsolutePath.EndsWith(".json", StringComparison.OrdinalIgnoreCase));
    }

    private static bool CustomUrlMatchesFormat(string? value, RouterRuleSetFormat format) {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri)) return false;
        return format == RouterRuleSetFormat.Binary
            ? uri.AbsolutePath.EndsWith(".srs", StringComparison.OrdinalIgnoreCase)
            : uri.AbsolutePath.EndsWith(".json", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsAddress(string? value, AddressFamily family) {
        return string.IsNullOrWhiteSpace(value) ||
               (IPAddress.TryParse(value, out var address) &&
                address.AddressFamily == family);
    }

    private static bool IsValidCidr(string? value) {
        if (string.IsNullOrWhiteSpace(value)) return false;
        var parts = value.Split('/', StringSplitOptions.TrimEntries);
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var address) ||
            !int.TryParse(parts[1], out var prefix)) return false;
        var max = address.AddressFamily == AddressFamily.InterNetwork ? 32 :
            address.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : -1;
        return prefix >= 0 && prefix <= max;
    }
}