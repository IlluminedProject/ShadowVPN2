using FluentValidation;

namespace ShadowVPN2.Contracts.Routing;

public sealed class NodeWarpSettingsValidator : AbstractValidator<NodeWarpSettings> {
    public NodeWarpSettingsValidator() {
        RuleFor(x => x.Protocols).Must(protocols => protocols is null ||
                                                    (protocols.Count > 0 && protocols.All(Enum.IsDefined) &&
                                                     protocols.Distinct().Count() == protocols.Count))
            .WithMessage("Node WARP protocols must be non-empty, valid, and unique when specified");
        RuleFor(x => x.SelectionMode).Must(mode => mode is null || Enum.IsDefined(mode.Value));
        RuleFor(x => x.PoolSize).Must(size => size is null or >= 1 and <= 16);
        RuleFor(x => x.ReserveSize).Must(size => size is null or >= 0 and <= 8);
        RuleFor(x => x.BindInterface).Must(value => value is null || !string.IsNullOrWhiteSpace(value));
        RuleFor(x => x.IngressFilter).Must(IsValidFilter);
        RuleFor(x => x.EgressFilter).Must(IsValidFilter);
    }

    private static bool IsValidFilter(WarpLocationFilter? filter) {
        if (filter is null) return true;
        if (!Enum.IsDefined(filter.Mode) || filter.Codes is null) return false;
        if (filter.Mode == WarpLocationFilterMode.Any) return filter.Codes.Count == 0;
        return filter.Codes.Count > 0 && filter.Codes.All(code => code is not null && code.Length is >= 2 and <= 5 &&
                                                                  code.All(character =>
                                                                      character is >= 'A' and <= 'Z'
                                                                          or >= 'a' and <= 'z'));
    }
}