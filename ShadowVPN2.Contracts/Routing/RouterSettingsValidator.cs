using System.Net;
using System.Net.Sockets;
using FluentValidation;

namespace ShadowVPN2.Contracts.Routing;

public sealed class RouterSettingsValidator : AbstractValidator<RouterSettingsRequest> {
    private const string TagError = "Tags must be unique and contain only letters a–z, digits, underscores or hyphens";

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
                exit.RuleFor(x => x.Tags).Must(ValidTags).WithMessage(TagError);
                exit.RuleFor(x => x.Target)
                    .Must(target => target is null || ValidScope(target.NodeScope, target.NodeIds))
                    .WithMessage(
                        "Exit node scope requires an empty list for All or unique non-empty node IDs for Include/Exclude");
                exit.RuleFor(x => x.Target).NotNull().WithMessage("Exit target is required")
                    .SetInheritanceValidator(validators => {
                        validators.Add(CreateLocalWarpValidator());
                        validators.Add(CreateExternalProxyValidator());
                    });
                exit.When(x => x.Target is not null, () => exit.RuleFor(x => x.Target).Must(target => target switch {
                    LocalDirectExitTarget direct => IsAddress(direct.Inet4BindAddress, AddressFamily.InterNetwork) &&
                                                    IsAddress(direct.Inet6BindAddress, AddressFamily.InterNetworkV6),
                    LocalWarpExitTarget => true,
                    ExternalProxyExitTarget => true,
                    _ => false
                }).WithMessage("Exit target must be supported and use valid IPv4/IPv6 bind addresses"));
            });
            RuleFor(x => x.Router.Exits).Must(UniqueExits).WithMessage("Exit IDs must be unique and non-empty");
            RuleFor(x => x.Router.Policies).NotNull().WithMessage("Policies collection is required");
            RuleForEach(x => x.Router.Policies).NotNull().WithMessage("Policy entries cannot be null")
                .ChildRules(policy => {
                    policy.RuleFor(x => x.Id).NotEmpty();
                    policy.RuleFor(x => x.Name).NotEmpty();
                    policy.RuleFor(x => x.Tiers).NotNull().NotEmpty().WithMessage("Policies require at least one tier");
                    policy.RuleFor(x => x.Tiers).Must(tiers => tiers is not null && tiers.All(tier =>
                            tier is not null &&
                            tier.Include is not null && tier.Exclude is not null &&
                            tier.Include.All(RouterPolicyResolver.IsValidExpression) &&
                            tier.Exclude.All(RouterPolicyResolver.IsValidExpression)))
                        .WithMessage("Policy include and exclude expressions are invalid");
                    policy.RuleFor(x => x.Fallback).IsInEnum();
                    policy.RuleFor(x => x.ProbeUrlOverride).Must(url => url is null || IsHttpUrl(url))
                        .WithMessage("Policy probe URL must be an absolute HTTP or HTTPS URL");
                    policy.RuleFor(x => x.ProbeIntervalSeconds).GreaterThan(0);
                    policy.RuleFor(x => x.ProbeTimeoutMs).GreaterThanOrEqualTo(100);
                    policy.RuleFor(x => x.SwitchToleranceMs).GreaterThanOrEqualTo(0);
                    policy.RuleFor(x => x.FailThreshold).GreaterThan(0);
                    policy.RuleFor(x => x.RecoverThreshold).GreaterThan(0);
                    policy.RuleForEach(x => x.Tiers).NotNull().ChildRules(tier => {
                        tier.RuleFor(x => x.Mode).IsInEnum();
                        tier.RuleFor(x => x.MeshStrategy).IsInEnum();
                    });
                    policy.RuleFor(x => x.ProbeTimeoutMs)
                        .Must((item, timeout) => timeout <= item.ProbeIntervalSeconds * 1000L)
                        .WithMessage("Policy probe timeout must not exceed its interval");
                });
            RuleFor(x => x.Router.Policies).Must(UniquePolicies).WithMessage("Policy IDs must be unique and non-empty");
            RuleFor(x => x.Router.NodeTags).NotNull().WithMessage("Node tags collection is required");
            RuleForEach(x => x.Router.NodeTags).NotNull().ChildRules(tags => {
                tags.RuleFor(x => x.NodeId).NotEmpty();
                tags.RuleFor(x => x.Tags).Must(ValidTags).WithMessage(TagError);
            });
            RuleFor(x => x.Router.NodeTags).Must(items => items is not null && items.All(item => item is not null) &&
                                                          items.Select(x => x.NodeId).Distinct().Count() == items.Count)
                .WithMessage("Node tag entries require unique node IDs");
            RuleFor(x => x.Router.Rules).NotNull().WithMessage("Rules collection is required");
            RuleForEach(x => x.Router.Rules).NotNull().WithMessage("Rule entries cannot be null").ChildRules(rule => {
                rule.RuleFor(x => x.Id).NotEmpty();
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
                .WithMessage("Node default route targets must refer to configured policies");
            RuleFor(x => x.Router.Policies).Must(PolicyReferencesResolve)
                .WithMessage("Policy references must refer to configured policies");
            RuleFor(x => x.Router.Policies).Must(PoliciesAreAcyclic)
                .WithMessage("Policy references must not contain cycles");
            RuleFor(x => x.Router.Rules)
                .Must((request, rules) => rules is not null &&
                                          rules.All(rule =>
                                              rule is not null && RouteResolves(request.Router, rule.Route)))
                .WithMessage("Route targets must refer to configured policies");
            RuleFor(x => x.Router.DefaultRoute).Must(route => route is not null)
                .WithMessage("Default route is required");
            RuleFor(x => x.Router.DefaultRoute).Must((request, route) => RouteResolves(request.Router, route))
                .WithMessage("Default route targets must refer to configured policies");
        });
    }

    private static InlineValidator<ExternalProxyExitTarget> CreateExternalProxyValidator() {
        var validator = new InlineValidator<ExternalProxyExitTarget>();
        validator.RuleFor(x => x.OutboundJson).NotEmpty().Unless(x => x.HasSecret);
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
        if (settings is null || route is null) return false;
        return route.Kind switch {
            RouterRouteKind.Policy => route.TargetId.HasValue && settings.Policies is not null &&
                                      settings.Policies.Any(item => item is not null && item.Id == route.TargetId),
            RouterRouteKind.Selector => true,
            RouterRouteKind.Local or RouterRouteKind.Block => !route.TargetId.HasValue && route.TargetSelector is null,
            _ => false
        };
    }

    private static bool UniquePolicies(IReadOnlyCollection<RouterPolicy?>? items) {
        return items is not null && items.All(item => item is not null && item.Id != Guid.Empty) &&
               items.Select(item => item!.Id).Distinct().Count() == items.Count;
    }

    private static bool UniqueExits(IReadOnlyCollection<RouterExit?>? items) {
        return items is not null &&
               items.All(item => item is not null && item.Id != Guid.Empty) &&
               items.Select(item => item!.Id).Distinct().Count() == items.Count;
    }

    private static bool ValidTags(IReadOnlyCollection<string>? tags) {
        return tags is not null &&
               tags.All(tag =>
                   tag is not null &&
                   RouterPolicyResolver.IsValidManualTag(
                       RouterPolicyResolver.NormalizeManualTag(
                           tag))) &&
               tags.Select(RouterPolicyResolver
                       .NormalizeManualTag)
                   .Distinct(StringComparer.Ordinal).Count() ==
               tags.Count;
    }

    private static bool ValidScope(RouterRuleNodeScope scope, IReadOnlyCollection<Guid>? ids) {
        return scope switch {
            RouterRuleNodeScope.All => ids is null or { Count: 0 },
            RouterRuleNodeScope.Include or RouterRuleNodeScope.Exclude => ids is { Count: > 0 } &&
                                                                          ids.All(id => id != Guid.Empty) &&
                                                                          ids.Distinct().Count() == ids.Count,
            _ => false
        };
    }

    private static IEnumerable<Guid> PolicyReferences(RouterPolicy policy) {
        foreach (var tier in policy.Tiers ?? []) {
            if (tier is null) continue;
            foreach (var expression in (tier.Include ?? []).Concat(tier.Exclude ?? [])) {
                if (!RouterPolicyResolver.IsValidExpression(expression)) continue;
                foreach (var term in expression.Split('|', StringSplitOptions.TrimEntries)
                             .SelectMany(alternative => alternative.Split('+', StringSplitOptions.TrimEntries))) {
                    if (RouterPolicyResolver.TryPolicyReference(term, out var id))
                        yield return id;
                }
            }
        }
    }

    private static bool PolicyReferencesResolve(IReadOnlyCollection<RouterPolicy?>? policies) {
        if (!UniquePolicies(policies)) return true;
        var ids = policies!.Select(policy => policy!.Id).ToHashSet();
        return policies!.SelectMany(policy => PolicyReferences(policy!)).All(ids.Contains);
    }

    private static bool PoliciesAreAcyclic(IReadOnlyCollection<RouterPolicy?>? policies) {
        if (!UniquePolicies(policies)) return true;
        var edges = policies!.ToDictionary(policy => policy!.Id,
            policy => PolicyReferences(policy!).Distinct().ToArray());
        var active = new HashSet<Guid>();
        var done = new HashSet<Guid>();
        return edges.Keys.All(Visit);

        bool Visit(Guid id) {
            if (done.Contains(id) || !edges.TryGetValue(id, out var children)) return true;
            if (!active.Add(id) || !children.All(Visit)) return false;
            active.Remove(id);
            done.Add(id);
            return true;
        }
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