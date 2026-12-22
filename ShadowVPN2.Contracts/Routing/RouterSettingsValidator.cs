using System.Net;
using System.Net.Sockets;
using FluentValidation;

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
                exit.RuleFor(x => x.Target).NotNull().WithMessage("Exit target is required")
                    .SetInheritanceValidator(validators => {
                        validators.Add(CreateLocalWarpValidator());
                        validators.Add(CreateExternalProxyValidator());
                    });
                exit.When(x => x.Target is not null, () => exit.RuleFor(x => x.Target).Must(target => target switch {
                    NodeExitTarget node => node.NodeId != Guid.Empty,
                    LocalDirectExitTarget direct => IsAddress(direct.Inet4BindAddress, AddressFamily.InterNetwork) &&
                                                    IsAddress(direct.Inet6BindAddress, AddressFamily.InterNetworkV6),
                    LocalWarpExitTarget => true,
                    ExternalProxyExitTarget => true,
                    _ => false
                }).WithMessage("Exit target must contain a valid node ID or valid IPv4/IPv6 bind addresses"));
            });
            RuleFor(x => x.Router.Exits).Must(UniqueExits).WithMessage("Exit IDs must be unique and non-empty");
            RuleFor(x => x.Router.Groups).NotNull().WithMessage("Groups collection is required");
            RuleForEach(x => x.Router.Groups).NotNull().WithMessage("Group entries cannot be null")
                .ChildRules(group => {
                    group.RuleFor(x => x.Id).NotEmpty();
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
                rule.RuleFor(x => x.Protocols).NotNull()
                    .Must(protocols => protocols is not null && protocols.All(protocol =>
                        protocol is not null && RouterTrafficProtocols.Labels.ContainsKey(protocol)))
                    .WithMessage($"Protocols must be one of: {string.Join(", ", RouterTrafficProtocols.Labels.Keys)}");
                rule.RuleFor(x => x.DestinationPorts).NotNull()
                    .Must(values =>
                        values is not null && values.All(value =>
                            value is not null && value.From >= 1 && value.From <= value.To))
                    .WithMessage("Destination port ranges must satisfy 1 <= From <= To");
                rule.RuleFor(x => x.Networks).NotNull()
                    .Must(networks => networks is not null && networks.All(network => Enum.IsDefined(network)))
                    .WithMessage("Networks must be TCP or UDP");
                rule.RuleFor(x => x.Route).NotNull().WithMessage("Rule route is required")
                    .SetValidator(new RouterRouteValidator());
                rule.RuleFor(x => x.TargetsText).NotNull().Custom((text, context) => {
                    var item = context.InstanceToValidate;
                    var targets = RouterRuleTargetParser.Parse(text);
                    foreach (var error in targets.Errors)
                        context.AddFailure($"Line {error.LineNumber}: {error.Message}");
                    if (item.Enabled && targets.Errors.Count == 0 && !targets.HasTargets &&
                        item.Protocols is not { Count: > 0 } && item.Networks is not { Count: > 0 } &&
                        item.DestinationPorts is not { Count: > 0 })
                        context.AddFailure("Enabled rules must have at least one condition");
                });
            });
            RuleFor(x => x.Router.Rules).Must(UniqueRules).WithMessage("Rule IDs must be unique and non-empty");
            RuleFor(x => x.Router.RuleSetSources).NotNull().WithMessage("Rule-set sources collection is required");
            RuleFor(x => x.Router.RuleSetSources).Must(sources => sources is not null &&
                                                                  sources.All(source =>
                                                                      source is not null && source.Id != Guid.Empty) &&
                                                                  sources.DistinctBy(source => source.Id).Count() ==
                                                                  sources.Count)
                .WithMessage("Rule-set source IDs must be unique and non-empty");
            RuleForEach(x => x.Router.RuleSetSources).NotNull().WithMessage("Rule-set source entries cannot be null")
                .ChildRules(source => {
                    source.RuleFor(x => x.Name).NotEmpty();
                    source.RuleFor(x => x.Kind).IsInEnum();
                    source.RuleFor(x => x.Format).IsInEnum();
                    source.RuleFor(x => x.Url).Must(IsHttpsRuleSetUrl).When(x => x.Kind == RouterRuleSetSourceKind.Url)
                        .WithMessage("Rule-set source URLs must be absolute HTTPS URLs without credentials");
                    source.RuleFor(x => x.InlineContent).Custom((content, context) => {
                        var targets = RouterPlainTextRuleSetParser.Parse(content);
                        foreach (var error in targets.Errors)
                            context.AddFailure($"Line {error.LineNumber}: {error.Message}");
                        if (!targets.HasTargets && targets.Errors.Count == 0)
                            context.AddFailure("Inline rule-set sources must contain at least one target");
                    }).When(x => x.Kind == RouterRuleSetSourceKind.Inline);
                    source.RuleFor(x => x.TagName).NotEmpty().When(x => !RouterRuleSetSourceFormats.IsCollection(x));
                    source.RuleFor(x => x.TagName).Must(tag => string.IsNullOrEmpty(tag) ||
                                                               RouterRuleTargetParser.IsValidTag(tag.AsSpan()))
                        .WithMessage("Invalid rule-set tag name")
                        .When(x => !RouterRuleSetSourceFormats.IsCollection(x));
                    source.RuleFor(x => x.TagPrefix).Must(prefix => string.IsNullOrEmpty(prefix) ||
                                                                    RouterRuleTargetParser.IsTagComponent(
                                                                        prefix.AsSpan()))
                        .WithMessage("Invalid rule-set tag prefix")
                        .When(RouterRuleSetSourceFormats.IsCollection);
                });
            RuleFor(x => x.Router).Custom((settings, context) => {
                if (settings.Rules is null || settings.RuleSetSources is null ||
                    settings.RuleSetSources.Any(source => source is { Enabled: true })) return;
                if (!settings.Enabled) return;
                // With enabled sources, tag membership and attributes are resolved against the server index.
                for (var index = 0; index < settings.Rules.Count; index++) {
                    if (settings.Rules[index] is not { Enabled: true } rule) continue;
                    foreach (var reference in RouterRuleTargetParser.Parse(rule.TargetsText).RuleSetReferences) {
                        context.AddFailure($"Router.Rules[{index}].TargetsText",
                            $"Line {reference.LineNumber}: Rule set '{reference.Tag}' not found in enabled sources");
                    }
                }
            });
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

    private static InlineValidator<ExternalProxyExitTarget> CreateExternalProxyValidator() {
        var validator = new InlineValidator<ExternalProxyExitTarget>();
        validator.RuleFor(x => x.ExternalProxyId).NotEmpty();
        validator.RuleFor(x => x.NodeScope).IsInEnum();
        validator.RuleFor(x => x.NodeIds).Must((item, ids) => item.NodeScope switch {
            RouterRuleNodeScope.All => ids is null || ids.Count == 0,
            RouterRuleNodeScope.Include or RouterRuleNodeScope.Exclude => ids is { Count: > 0 } &&
                                                                          ids.All(id => id != Guid.Empty) &&
                                                                          ids.Distinct().Count() == ids.Count,
            _ => false
        }).WithMessage(
            "External proxy node scope requires an empty node list for All or unique non-empty node IDs for Include/Exclude");
        return validator;
    }


    private static InlineValidator<LocalWarpExitTarget> CreateLocalWarpValidator() {
        var validator = new InlineValidator<LocalWarpExitTarget>();
        validator.RuleFor(x => x.Protocols).NotNull().NotEmpty()
            .Must(protocols => protocols is not null && protocols.All(protocol => Enum.IsDefined(protocol)) &&
                               protocols.Distinct().Count() == protocols.Count)
            .WithMessage("LocalWarp protocols must be non-empty, valid, and unique");
        validator.RuleFor(x => x.SelectionMode).IsInEnum();
        validator.RuleFor(x => x.BalanceMode).IsInEnum();
        validator.RuleFor(x => x.PoolSize).InclusiveBetween(1, 16);
        validator.RuleFor(x => x.ReserveSize).InclusiveBetween(0, 8);
        validator.RuleFor(x => x).Must(x => x.PoolSize + x.ReserveSize <= 16)
            .WithMessage("LocalWarp pool and reserve size must total at most 16 slots");
        validator.RuleFor(x => x.IngressFilter).NotNull().SetValidator(CreateLocationFilterValidator());
        validator.RuleFor(x => x.EgressFilter).NotNull().SetValidator(CreateLocationFilterValidator());
        return validator;
    }

    private static InlineValidator<WarpLocationFilter> CreateLocationFilterValidator() {
        var validator = new InlineValidator<WarpLocationFilter>();
        validator.RuleFor(x => x.Mode).IsInEnum();
        validator.RuleFor(x => x).Custom((filter, context) => {
            var codes = filter.Codes;
            if (codes is null) {
                context.AddFailure(nameof(filter.Codes), "Location code list is required");
                return;
            }

            for (var index = 0; index < codes.Count; index++) {
                var code = codes[index];
                if (code is not null)
                    codes[index] = code.Trim().ToUpperInvariant();
            }

            var validCodes = codes.All(code => code is not null && IsWarpLocationCode(code));
            if (filter.Mode == WarpLocationFilterMode.Any) {
                if (codes.Count != 0)
                    context.AddFailure(nameof(filter.Codes), "Any location filter requires an empty code list");
                return;
            }

            if (filter.Mode is WarpLocationFilterMode.AllowOnly or WarpLocationFilterMode.Exclude) {
                if (codes.Count == 0)
                    context.AddFailure(nameof(filter.Codes), "Location filter requires at least one code");
                else if (!validCodes)
                    context.AddFailure(nameof(filter.Codes), "Location codes must contain 2 to 5 Latin letters");
            }
        });
        return validator;
    }

    private static bool IsWarpLocationCode(string code) {
        return code.Length is >= 2 and <= 5 && code.All(character => character is >= 'A' and <= 'Z');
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

    private static bool IsHttpUrl(string? value) {
        return value is not null &&
               Uri.TryCreate(value, UriKind.Absolute, out var uri) &&
               uri.Scheme is "http" or "https";
    }

    private static bool IsHttpsRuleSetUrl(string? value) {
        return Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps &&
               uri.Host.Length > 0 && uri.UserInfo.Length == 0;
    }

    private static bool IsAddress(string? value, AddressFamily family) {
        return string.IsNullOrWhiteSpace(value) ||
               (IPAddress.TryParse(value, out var address) &&
                address.AddressFamily == family);
    }
}